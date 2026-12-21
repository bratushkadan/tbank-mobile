package tbank

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

var ErrLogin = errors.New("NEED_LOGIN")
var ErrCache = errors.New("SESSION_STORAGE_ERROR")

// Credentials must only travel between the private session file and the auth provider.
type Credentials struct {
	Session
	Refresh  string          `json:"refresh"`
	Issued   time.Time       `json:"issued"`
	Identity json.RawMessage `json:"identity"`
}
type Exchange func(context.Context, *Credentials) (Credentials, error)
type Cache struct {
	Dir      string
	Exchange Exchange
}

func (c Cache) Login(ctx context.Context) error {
	_, err := c.load(ctx, true, "")
	return err
}
func (c Cache) Source(ctx context.Context, rejected string) (Session, error) {
	return c.load(ctx, false, rejected)
}
func (c Cache) load(ctx context.Context, login bool, rejected string) (Session, error) {
	if os.MkdirAll(c.Dir, 0700) != nil {
		return Session{}, ErrCache
	}
	info, err := os.Lstat(c.Dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return Session{}, ErrCache
	}
	dir, err := os.Open(c.Dir)
	if err != nil {
		return Session{}, ErrCache
	}
	defer dir.Close()
	// Lock the directory, not the file that is replaced during rotation.
	for {
		err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if err != syscall.EWOULDBLOCK {
			return Session{}, ErrCache
		}
		select {
		case <-ctx.Done():
			return Session{}, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	path := filepath.Join(c.Dir, "session.json")
	var previous *Credentials
	if !login {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			return Session{}, ErrLogin
		}
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			return Session{}, ErrCache
		}
		raw, err := os.ReadFile(path)
		var current Credentials
		if err != nil || json.Unmarshal(raw, &current) != nil || !current.valid() {
			return Session{}, ErrCache
		}
		if current.Access != rejected && time.Until(current.Expires) > time.Minute {
			return current.Session, nil
		}
		previous = &current
	}
	fresh, err := c.Exchange(ctx, previous)
	if err != nil {
		return Session{}, err
	}
	if !fresh.valid() {
		return Session{}, errors.New("INVALID_AUTH_RESPONSE")
	}
	if err = save(path, fresh); err != nil {
		return Session{}, ErrCache
	}
	return fresh.Session, nil
}

func (c Credentials) valid() bool {
	return c.Refresh != "" && c.Access != "" && !c.Issued.IsZero() && c.Expires.After(c.Issued) && len(c.Identity) > 0 && c.Identity[0] == '{'
}
func save(path string, v Credentials) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".session-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(v)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}
