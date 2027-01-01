package provisioner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/luthermonson/go-proxmox"
)

var virtioMAC = regexp.MustCompile(`^virtio=([0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5})$`)

// Only one inherited access NIC is supported. Read back the actual MAC
// after the clone and per-VM firewall configuration have settled.
func (p *pmox) runnerMAC(c *proxmox.VirtualMachineConfig) (string, error) {
	nic := strings.Split(c.Nets["net0"], ",")
	mac := virtioMAC.FindStringSubmatch(nic[0])
	if len(c.Nets) != 1 || mac == nil {
		return "", errors.New("expected a single VirtIO net0")
	}
	// Recheck the actual access port on each seed verification. Reject
	// ambiguous duplicate fields even if one value matches the profile.
	fields := make(map[string]string)
	for _, option := range nic[1:] {
		key, value, ok := strings.Cut(option, "=")
		_, duplicate := fields[key]
		if !ok || key == "" || strings.TrimSpace(key) != key || duplicate || key == "trunks" || key == "virtio" {
			return "", errors.New("invalid runner access NIC options")
		}
		fields[key] = value
	}
	if fields["bridge"] != p.cfg.Network.Bridge || fields["tag"] != fmt.Sprint(p.cfg.Network.VLANTag) {
		return "", errors.New("expected runner access bridge and VLAN")
	}
	flag, present := fields["firewall"]
	if p.cfg.RunnerIsolation == "external" {
		if present && flag != "0" && flag != "1" {
			return "", errors.New("invalid runner NIC firewall flag")
		}
	} else if flag != "1" {
		return "", errors.New("expected runner NIC firewall")
	}
	if c.CIType != "nocloud" || c.CIUpgrade == nil || bool(*c.CIUpgrade) || c.CIUser != "" || c.CIPassword != "" || c.SSHKeys != "" {
		return "", errors.New("expected NoCloud without login settings or upgrades")
	}
	return strings.ToLower(mac[1]), nil
}

func (p *pmox) snippets(vm *VM, mac string) (string, map[string]string) {
	prefix := fmt.Sprintf("runner-%d-", vm.VMID)
	storage := p.cfg.Storage.Snippets + ":snippets/" + prefix
	custom := "user=" + storage + "user.yaml,network=" + storage + "network.yaml,meta=" + storage + "meta.yaml"
	user := fmt.Sprintf("#cloud-config\nhostname: runner-%d\nusers: []\ndisable_root: true\nssh_pwauth: false\n", vm.VMID)
	network := fmt.Sprintf("version: 2\nethernets:\n  primary:\n    match:\n      macaddress: %q\n    dhcp4: true\n    dhcp-identifier: mac\n", mac)
	if len(p.cfg.RunnerDNS) == 0 {
		user += "package_upgrade: false\n"
	} else {
		// Config validation restricts both lists to IPv4 literals. Replace the
		// main configuration so DHCP and distro source directories cannot add peers.
		network += fmt.Sprintf(`    dhcp4-overrides:
      use-dns: false
      use-ntp: false
    nameservers:
      addresses: [%s]
    accept-ra: true
`, strings.Join(p.cfg.RunnerDNS, ", "))
		user += `package_update: false
package_upgrade: false
write_files:
  - path: /etc/chrony/chrony.conf
    owner: root:root
    permissions: '0644'
    content: |
`
		for _, peer := range p.cfg.RunnerNTP {
			user += "      server " + peer + " iburst minpoll 8 maxpoll 12\n"
		}
		user += `      driftfile /var/lib/chrony/chrony.drift
      maxupdateskew 100.0
      rtcsync
      makestep 1 3
      leapseclist /usr/share/zoneinfo/leap-seconds.list
      port 0
runcmd:
  - [systemctl, restart, chrony.service]
`
	}
	return custom, map[string]string{
		prefix + "meta.yaml":    "instance-id: " + vm.InstanceID + "\n",
		prefix + "user.yaml":    user,
		prefix + "network.yaml": network,
	}
}

// Check the same storage marker for publication and every admission
// recheck, even if a replacement directory contains matching files.
func (p *pmox) openSeedDir() (*os.Root, error) {
	dir, err := os.OpenRoot(p.cfg.RunnerSnippetDir)
	if err != nil {
		return nil, err
	}
	marker, err := dir.ReadFile(".runner-storage")
	if err != nil || string(marker) != p.cfg.Storage.Snippets+"\n" {
		_ = dir.Close()
		return nil, errors.New("runner snippet storage marker missing or incorrect")
	}
	return dir, nil
}

// Replace a bounded set of nonsecret files per slot, only while stopped.
func (p *pmox) publishSeed(files map[string]string) error {
	dir, err := p.openSeedDir()
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	for name, data := range files {
		tmp := "." + uuid.NewString()
		if err := dir.WriteFile(tmp, []byte(data), 0600); err != nil {
			return err
		}
		if err := dir.Chmod(tmp, 0640); err != nil {
			_ = dir.Remove(tmp)
			return err
		}
		if err := dir.Rename(tmp, name); err != nil {
			_ = dir.Remove(tmp)
			return err
		}
	}
	return nil
}

func (p *pmox) bindSeed(ctx context.Context, vm *VM) error {
	if p.cfg.RunnerGeneration == "" {
		return nil
	}
	current, err := p.getOwnedVM(ctx, vm)
	if err != nil {
		return err
	}
	if current.Status != "stopped" || current.VirtualMachineConfig.CICustom != "" {
		return errors.New("runner must be stopped with no inherited snippets")
	}
	mac, err := p.runnerMAC(current.VirtualMachineConfig)
	if err != nil {
		return err
	}
	vm.InstanceID = "iid-" + uuid.NewString()
	custom, files := p.snippets(vm, mac)
	if err := p.publishSeed(files); err != nil {
		return fmt.Errorf("publish NoCloud seed: %w", err)
	}
	if err := current.ConfigSync(ctx, proxmox.VirtualMachineOption{Name: "cicustom", Value: custom}); err != nil {
		return fmt.Errorf("set NoCloud seed: %w", err)
	}
	if err := p.verifySeed(ctx, vm); err != nil {
		return err
	}
	vm.startedAt = time.Now()
	return nil
}

func (p *pmox) verifySeed(ctx context.Context, vm *VM) error {
	current, err := p.getOwnedVM(ctx, vm)
	if err != nil {
		return err
	}
	mac, err := p.runnerMAC(current.VirtualMachineConfig)
	if err != nil {
		return err
	}
	custom, files := p.snippets(vm, mac)
	actual := strings.Split(current.VirtualMachineConfig.CICustom, ",")
	expected := strings.Split(custom, ",")
	slices.Sort(actual)
	slices.Sort(expected)
	if !slices.Equal(actual, expected) {
		return errors.New("unexpected runner snippet references")
	}
	dir, err := p.openSeedDir()
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	for name, want := range files {
		data, err := dir.ReadFile(name)
		if err != nil || string(data) != want {
			return errors.New("runner seed changed")
		}
	}
	return nil
}
