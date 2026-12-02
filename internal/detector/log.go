package detector

import (
	"bufio"
	"errors"
	"io"
	"os"
	"syscall"
)

const maxLine = 32 << 10

type Offset struct {
	Device   uint64 `json:"device"`
	Inode    uint64 `json:"inode"`
	Position int64  `json:"position"`
	Partial  []byte `json:"partial,omitempty"`
	Dropping bool   `json:"dropping,omitempty"`
}

// ReadLog checkpoints partial lines and never allocates proportional to the log size.
// New sources, if requested, start at EOF while replaced/truncated sources start at zero.
func ReadLog(path string, previous Offset, budget int, startAtEnd bool, line func(string)) (Offset, int, error) {
	f, current, size, err := openLog(path)
	if err != nil {
		return previous, 0, err
	}
	defer f.Close()
	if previous.Inode == 0 && startAtEnd {
		current.Position = size
		return current, 0, nil
	}

	used := 0
	same := previous.Device == current.Device && previous.Inode == current.Inode
	if !same && previous.Inode != 0 && previous.Position >= 0 {
		old, identity, oldSize, openErr := openLog(path + ".1")
		if openErr == nil {
			defer old.Close()
			if identity.Device == previous.Device && identity.Inode == previous.Inode && oldSize > previous.Position {
				oldBudget := min(int64(budget), oldSize-previous.Position)
				drained, read, err := consumeLog(old, previous, int(oldBudget), line)
				if err != nil || drained.Position < oldSize {
					return drained, read, err
				}
				used = read
			}
		} else if !errors.Is(openErr, os.ErrNotExist) && !errors.Is(openErr, errNotRegularLog) {
			return previous, 0, openErr
		}
	}
	if same && previous.Position >= 0 && previous.Position <= size {
		current = previous
	}
	next, read, err := consumeLog(f, current, budget-used, line)
	if err != nil && used == 0 {
		return previous, read, err
	}
	return next, used + read, err
}

var errNotRegularLog = errors.New("log is not a regular file")

func openLog(path string) (*os.File, Offset, int64, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, Offset{}, 0, err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, Offset{}, 0, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() {
		f.Close()
		return nil, Offset{}, 0, errNotRegularLog
	}
	return f, Offset{Device: uint64(stat.Dev), Inode: uint64(stat.Ino)}, info.Size(), nil
}

func consumeLog(f *os.File, cursor Offset, budget int, line func(string)) (Offset, int, error) {
	previous := cursor
	if _, err := f.Seek(cursor.Position, io.SeekStart); err != nil {
		return previous, 0, err
	}
	reader := bufio.NewReaderSize(io.LimitReader(f, int64(budget)), 4096)
	read := 0
	for {
		chunk, err := reader.ReadSlice('\n')
		read += len(chunk)
		if !cursor.Dropping {
			if len(cursor.Partial)+len(chunk) > maxLine {
				cursor.Partial = nil
				cursor.Dropping = true
			} else {
				cursor.Partial = append(cursor.Partial, chunk...)
			}
		}
		if err == nil {
			if !cursor.Dropping {
				line(string(cursor.Partial[:len(cursor.Partial)-1]))
			}
			cursor.Partial = cursor.Partial[:0]
			cursor.Dropping = false
		}
		if errors.Is(err, io.EOF) {
			cursor.Position += int64(read)
			return cursor, read, nil
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return previous, read, err
		}
	}
}
