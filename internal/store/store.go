package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

const maxJSON = 32 << 20

func Read(path string, dest any) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxJSON {
		return errors.New("invalid or oversized state file")
	}
	decoder := json.NewDecoder(io.LimitReader(f, maxJSON+1))
	if err := decoder.Decode(dest); err != nil {
		return fmt.Errorf("decode state: %w", err)
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("unexpected data after state JSON")
	}
	return nil
}

func Write(path string, value any) error {
	contents, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(contents) > maxJSON {
		return errors.New("state exceeds 32 MiB")
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".vpsguard-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(contents); err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return d.Sync()
}

func Lock(dir, name string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(dir, name+".lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("state is locked: %w", err)
	}
	return f, nil
}
