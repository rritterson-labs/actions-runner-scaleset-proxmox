package isolated

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

var ErrBlocked = errors.New("admission fenced")

type Record struct {
	Boot         string
	Job          Job
	Binding      Binding
	Stage        string
	Live         bool
	Prefix       Prefix
	Deadline     time.Time
	Tasks        []string
	Registration int64
	Expires      time.Time
	Events       []string
}

// Journal requires a provisioned private local directory on persistent Linux
// storage. It serializes one controller host only. External writers must be
// fenced separately by the actual resource authorities.
type Journal struct{ Dir string }

func (j Journal) update(fn func(*Record) error) error {
	d, err := os.Open(j.Dir)
	if err != nil {
		return err
	}
	defer d.Close()
	st, err := d.Stat()
	if err != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return ErrBlocked
	}
	if err = syscall.Flock(int(d.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	path := filepath.Join(j.Dir, "lease.json")
	var r Record
	raw, err := os.ReadFile(path)
	if err == nil {
		if json.Unmarshal(raw, &r) != nil || r.Stage == "" || r.Binding.Generation == "" {
			return ErrBlocked
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if err = fn(&r); err != nil {
		return err
	}
	buf, err := json.Marshal(r)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(j.Dir, ".intent-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(buf); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	return d.Sync()
}

func (j Journal) Load() (Record, error) {
	var r Record
	err := j.update(func(old *Record) error {
		r = *old
		return errRead
	})
	if errors.Is(err, errRead) {
		return r, nil
	}
	return Record{}, err
}

var errRead = errors.New("read only")

func (j Journal) reserve(next Record) error {
	return j.update(func(old *Record) error {
		if old.Stage != "" && old.Stage != "released" {
			return ErrBlocked
		}
		if old.Binding.Generation == next.Binding.Generation || old.Binding.MAC == next.Binding.MAC {
			return ErrBlocked
		}
		*old = next
		return nil
	})
}

func (j Journal) move(b Binding, from, to string, result Receipt) error {
	return j.update(func(r *Record) error {
		if r.Binding != b || r.Stage != from {
			return ErrBlocked
		}
		r.Stage = to
		r.Events = append(r.Events, to)
		if result.Task != "" {
			r.Tasks = append(r.Tasks, result.Task)
		}
		if to == "pending:ready" {
			r.Boot = result.Boot
		}
		if result.Registration != 0 {
			r.Registration = result.Registration
			r.Expires = result.Expires
		}
		return nil
	})
}

func (j Journal) intent(r Record, stage string) error {
	return j.update(func(old *Record) error {
		if old.Binding != r.Binding || old.Stage != r.Stage || old.Job != r.Job {
			return ErrBlocked
		}
		old.Deadline = r.Deadline
		old.Stage = stage
		old.Events = append(old.Events, stage)
		return nil
	})
}
