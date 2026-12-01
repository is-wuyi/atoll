package node

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"atoll/pkg/types"
)

var errShardRange = errors.New("invalid shard range")

type shardStageKey struct {
	objectID uint64
	epoch    uint64
}

type shardInterval struct {
	offset, size int64
}

type shardStage struct {
	mu       sync.Mutex
	dir      string
	manifest shardManifest
	received []shardInterval
}

type shardManifest struct {
	Version  int    `json:"version"`
	ObjectID uint64 `json:"object_id"`
	Epoch    uint64 `json:"epoch"`
	Size     int64  `json:"size"`
	Checksum uint32 `json:"checksum"`
}

func shardPartName(offset, size int64) string {
	return strconv.FormatInt(offset, 10) + "-" + strconv.FormatInt(size, 10) + ".part"
}

func parseShardPartName(name string) (shardInterval, bool) {
	var offset, size int64
	if _, err := fmt.Sscanf(name, "%d-%d.part", &offset, &size); err != nil || name != shardPartName(offset, size) || offset < 0 || size <= 0 {
		return shardInterval{}, false
	}
	return shardInterval{offset: offset, size: size}, true
}

func writeShardManifest(dir string, manifest shardManifest) error {
	raw, err := json.Marshal(manifest)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".manifest-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Link(name, filepath.Join(dir, "manifest.json")); err != nil {
		return err
	}
	return syncObjectDirectories(name)
}

func (n *Node) shardStageDir(id, epoch uint64) string {
	return filepath.Join(n.dataDir, "shard-staging", fmt.Sprintf("%02x", id%256), fmt.Sprintf("%d-%d", id, epoch))
}

func (n *Node) openShardStage(id, epoch uint64, plan types.ReplicationPlan) (*shardStage, error) {
	fence, err := n.readFence(id)
	if err != nil {
		return nil, err
	}
	if fence != nil {
		return nil, errObjectRetired
	}
	key := shardStageKey{objectID: id, epoch: epoch}
	if value, ok := n.shardStages.Load(key); ok {
		return value.(*shardStage), nil
	}
	object := plan.Object
	manifest := shardManifest{Version: 1, ObjectID: id, Epoch: epoch, Size: object.Size, Checksum: object.Checksum}
	if object.Size <= 0 || !object.ChecksumKnown || plan.WriteShards == nil {
		return nil, errShardRange
	}
	root := filepath.Join(n.dataDir, "shard-staging", fmt.Sprintf("%02x", id%256))
	dir := n.shardStageDir(id, epoch)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, err
	}
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errShardRange
	}
	manifestPath := filepath.Join(dir, "manifest.json")
	raw, err := os.ReadFile(manifestPath)
	if errors.Is(err, os.ErrNotExist) {
		if err := writeShardManifest(dir, manifest); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		raw, err = os.ReadFile(manifestPath)
	}
	if err != nil {
		return nil, err
	}
	var persisted shardManifest
	if err := json.Unmarshal(raw, &persisted); err != nil || persisted != manifest {
		return nil, errShardRange
	}
	stage := &shardStage{dir: dir, manifest: manifest}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.Name() == "manifest.json" || len(entry.Name()) > 0 && entry.Name()[0] == '.' {
			continue
		}
		interval, ok := parseShardPartName(entry.Name())
		if !ok || entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() || interval.offset > object.Size-interval.size {
			return nil, errShardRange
		}
		assigned := false
		for _, leg := range plan.WriteShards.Legs {
			self := uint64(n.nodeID.Load())
			if (leg.ToNodeID == self || leg.FromNodeID == self && leg.SourceEpoch == epoch) && leg.Offset == interval.offset && leg.Size == interval.size {
				assigned = true
				break
			}
		}
		info, err := entry.Info()
		if err != nil || !assigned || info.Size() != interval.size {
			return nil, errShardRange
		}
		for _, previous := range stage.received {
			if previous.offset < interval.offset+interval.size && interval.offset < previous.offset+previous.size {
				return nil, errShardRange
			}
		}
		stage.received = append(stage.received, interval)
	}
	sort.Slice(stage.received, func(i, j int) bool { return stage.received[i].offset < stage.received[j].offset })
	value, loaded := n.shardStages.LoadOrStore(key, stage)
	if loaded {
		return value.(*shardStage), nil
	}
	return stage, nil
}

func sameShardContent(a, b string) (bool, error) {
	left, err := os.Open(a)
	if err != nil {
		return false, err
	}
	defer left.Close()
	right, err := os.Open(b)
	if err != nil {
		return false, err
	}
	defer right.Close()
	leftBuf, rightBuf := make([]byte, 32*1024), make([]byte, 32*1024)
	for {
		leftN, leftErr := io.ReadFull(left, leftBuf)
		rightN, rightErr := io.ReadFull(right, rightBuf)
		if leftN != rightN || !bytes.Equal(leftBuf[:leftN], rightBuf[:rightN]) {
			return false, nil
		}
		if leftErr == io.EOF || leftErr == io.ErrUnexpectedEOF {
			if rightErr == io.EOF || rightErr == io.ErrUnexpectedEOF {
				return true, nil
			}
			return false, nil
		}
		if leftErr != nil || rightErr != nil {
			return false, errors.Join(leftErr, rightErr)
		}
	}
}

func (s *shardStage) contains(leg types.WriteShardLeg) bool {
	for _, current := range s.received {
		if current.offset == leg.Offset && current.size == leg.Size {
			return true
		}
	}
	return false
}

func (s *shardStage) has(leg types.WriteShardLeg) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.contains(leg)
}

func (s *shardStage) add(leg types.WriteShardLeg, body io.Reader) error {
	tmp, err := os.CreateTemp(s.dir, ".part-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	written, copyErr := io.Copy(tmp, io.LimitReader(body, leg.Size+1))
	if copyErr != nil {
		tmp.Close()
		return copyErr
	}
	if written != leg.Size {
		tmp.Close()
		return errShardRange
	}
	var extra [1]byte
	if count, err := body.Read(extra[:]); count != 0 || err != io.EOF {
		tmp.Close()
		return errShardRange
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	partPath := filepath.Join(s.dir, shardPartName(leg.Offset, leg.Size))
	for _, current := range s.received {
		if current.offset == leg.Offset && current.size == leg.Size {
			equal, err := sameShardContent(partPath, name)
			if err != nil {
				return err
			}
			if !equal {
				return errShardRange
			}
			return nil
		}
		if current.offset < leg.Offset+leg.Size && leg.Offset < current.offset+current.size {
			return errShardRange
		}
	}
	if err := os.Link(name, partPath); err != nil {
		return err
	}
	s.received = append(s.received, shardInterval{offset: leg.Offset, size: leg.Size})
	sort.Slice(s.received, func(i, j int) bool { return s.received[i].offset < s.received[j].offset })
	return syncObjectDirectories(partPath)
}

func (s *shardStage) reader() (io.Reader, int64, bool, error) {
	var count, end int64
	for _, current := range s.received {
		if current.offset != end {
			return nil, count, false, nil
		}
		count += current.size
		end += current.size
	}
	if end != s.manifest.Size {
		return nil, count, false, nil
	}
	return &shardStageReader{dir: s.dir, received: s.received}, count, true, nil
}

type shardStageReader struct {
	dir      string
	received []shardInterval
	next     int
	file     *os.File
	reader   io.Reader
	once     sync.Once
	err      error
}

func (r *shardStageReader) Read(p []byte) (int, error) {
	for {
		if r.file == nil {
			if r.next == len(r.received) {
				return 0, io.EOF
			}
			current := r.received[r.next]
			r.next++
			file, err := os.Open(filepath.Join(r.dir, shardPartName(current.offset, current.size)))
			if err != nil {
				return 0, err
			}
			r.file = file
			r.reader = io.LimitReader(file, current.size)
		}
		n, err := r.reader.Read(p)
		if err == io.EOF {
			closeErr := r.file.Close()
			r.file, r.reader = nil, nil
			if n > 0 {
				return n, nil
			}
			if closeErr != nil {
				return 0, closeErr
			}
			continue
		}
		return n, err
	}
}

func (r *shardStageReader) Close() error {
	r.once.Do(func() {
		if r.file != nil {
			r.err = r.file.Close()
			r.file = nil
		}
	})
	return r.err
}

func (s *shardStage) coverage(objectID, nodeID, epoch uint64) (types.WriteShardCoverageReport, error) {
	report := types.WriteShardCoverageReport{ObjectID: objectID, NodeID: nodeID, Epoch: epoch}
	for _, interval := range s.received {
		file, err := os.Open(filepath.Join(s.dir, shardPartName(interval.offset, interval.size)))
		if err != nil {
			return report, err
		}
		crc := types.NewCRC32C()
		size, copyErr := io.Copy(crc, file)
		closeErr := file.Close()
		if copyErr != nil || closeErr != nil || size != interval.size {
			return report, errors.Join(copyErr, closeErr, errShardRange)
		}
		report.Ranges = append(report.Ranges, types.WriteShardProof{Offset: interval.offset, Size: interval.size, Checksum: crc.Sum32()})
	}
	return report, nil
}

func (n *Node) shardStagingBytes() (int64, error) {
	var total int64
	root := filepath.Join(n.dataDir, "shard-staging")
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return errors.New("symlink in shard staging")
		}
		if entry.IsDir() || strings.HasPrefix(entry.Name(), ".") || entry.Name() == "manifest.json" {
			return nil
		}
		interval, ok := parseShardPartName(entry.Name())
		if !ok {
			return errShardRange
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() != interval.size || total > int64(^uint64(0)>>1)-info.Size() {
			return errors.Join(err, errShardRange)
		}
		total += info.Size()
		return nil
	})
	return total, err
}

func (n *Node) removeShardStages(id uint64) error {
	root := filepath.Join(n.dataDir, "shard-staging", fmt.Sprintf("%02x", id%256))
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		n.shardPullFailures.Delete(id)
		return nil
	}
	if err != nil {
		return err
	}
	prefix := fmt.Sprintf("%d-", id)
	var reserved int64
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), prefix) {
			continue
		}
		epoch, parseErr := strconv.ParseUint(strings.TrimPrefix(entry.Name(), prefix), 10, 64)
		if parseErr != nil || epoch == 0 || entry.Name() != fmt.Sprintf("%d-%d", id, epoch) {
			return errShardRange
		}
		key := shardStageKey{objectID: id, epoch: epoch}
		var stage *shardStage
		if value, ok := n.shardStages.Load(key); ok {
			stage = value.(*shardStage)
			stage.mu.Lock()
		}
		dir := filepath.Join(root, entry.Name())
		parts, err := os.ReadDir(dir)
		if err == nil {
			for _, part := range parts {
				interval, ok := parseShardPartName(part.Name())
				if !ok {
					continue
				}
				info, infoErr := part.Info()
				if infoErr != nil || info.Size() != interval.size {
					err = errors.Join(infoErr, errShardRange)
					break
				}
				reserved += info.Size()
			}
		}
		if err == nil {
			err = os.RemoveAll(dir)
		}
		if err == nil {
			n.shardStages.Delete(key)
		}
		if stage != nil {
			stage.mu.Unlock()
		}
		if err != nil {
			return err
		}
	}
	if err := syncObjectDirectories(filepath.Join(root, "manifest")); err != nil {
		return err
	}
	n.settleCapacity(0, reserved)
	n.shardPullFailures.Delete(id)
	return nil
}
