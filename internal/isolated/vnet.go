package isolated

import "regexp"

var vnetName = regexp.MustCompile("^[a-zA-Z][a-zA-Z0-9]{0,7}$")
var rawBridge = regexp.MustCompile("(?i)^vmbr[0-9]+$")

func validVNet(name string) bool {
	return vnetName.MatchString(name) && !rawBridge.MatchString(name)
}

// VNetState requires positive SDN inventory. A matching Linux bridge
// name alone cannot establish the active zone or isolation settings.
type VNetState struct {
	ID                                              string
	Active, VLANZone, IsolatedPorts, GuestVLANAware bool
}

func (p Profile) network() VNetState {
	return VNetState{ID: p.VNet, Active: true, VLANZone: true, IsolatedPorts: true}
}

func (v VNetState) matches(p Profile) bool {
	return validVNet(p.VNet) && v == p.network()
}

func (v Port) disconnected(p Profile) bool {
	return v.Network.matches(p) && v.VNet == p.VNet && v.Device == "net0" && v.Model == "virtio" &&
		v.NICs == 1 && v.NICFirewall && v.Tag == 0 && !v.Trunk && !v.Connected && !v.HA && !v.OnBoot
}
