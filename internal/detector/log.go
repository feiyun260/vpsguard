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
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return previous, 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return previous, 0, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() {
		return previous, 0, errors.New("log is not a regular file")
	}
	dev, inode := uint64(stat.Dev), uint64(stat.Ino)
	cursor := previous
	switch {
	case previous.Inode == 0 && startAtEnd:
		return Offset{Device: dev, Inode: inode, Position: info.Size()}, 0, nil
	case previous.Device != dev || previous.Inode != inode || previous.Position < 0 || previous.Position > info.Size():
		cursor = Offset{Device: dev, Inode: inode}
	}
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
