package node

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ResumeShardPulls re-enters persisted staging work after a process restart.
// The current authoritative plan and epoch are checked before any network I/O.
func (n *Node) ResumeShardPulls() error {
	root := filepath.Join(n.dataDir, "shard-staging")
	entries, err := os.ReadDir(root)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	seen := map[uint64]bool{}
	for _, bucket := range entries {
		if !bucket.IsDir() || bucket.Type()&os.ModeSymlink != 0 {
			continue
		}
		stages, readErr := os.ReadDir(filepath.Join(root, bucket.Name()))
		if readErr != nil {
			return readErr
		}
		for _, stage := range stages {
			if !stage.IsDir() || stage.Type()&os.ModeSymlink != 0 {
				continue
			}
			name := stage.Name()
			dash := strings.LastIndexByte(name, '-')
			if dash <= 0 {
				continue
			}
			id, parseErr := strconv.ParseUint(name[:dash], 10, 64)
			if parseErr != nil || id < 1 {
				continue
			}
			if !seen[id] {
				seen[id] = true
				n.pullAssignedShards(id)
			}
		}
	}
	return nil
}
