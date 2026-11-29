package types

import "testing"

func TestWriteShardRangesPlainAndAEAD(t *testing.T) {
	plain, err := WriteShardRanges(ContentObject{LogicalSize: 100000, StoredSize: 100000, Encoding: PlainEncoding})
	if err != nil || len(plain) != 2 || plain[0] != (WriteShardRange{Offset: 0, Size: 65536}) || plain[1] != (WriteShardRange{Offset: 65536, Size: 34464}) {
		t.Fatalf("plain shard ranges: %+v %v", plain, err)
	}
	logical := int64(AeadRecordPlaintext + 10)
	stored, err := AeadStoredSize(logical)
	if err != nil {
		t.Fatal(err)
	}
	object := ContentObject{LogicalSize: logical, StoredSize: stored, Encoding: AeadRecordEncoding}
	ranges, err := WriteShardRanges(object)
	if err != nil || len(ranges) != 2 {
		t.Fatalf("aead shard ranges: %+v %v", ranges, err)
	}
	if ranges[0] != (WriteShardRange{Offset: 0, Size: AeadRecordPlaintext + AeadRecordOverhead}) || ranges[1] != (WriteShardRange{Offset: AeadRecordPlaintext + AeadRecordOverhead, Size: 10 + AeadRecordOverhead}) || ranges[0].Size+ranges[1].Size != stored {
		t.Fatalf("aead record boundaries changed: %+v", ranges)
	}
	if !ValidWriteShardRange(object, ranges[0].Offset, ranges[0].Size) || ValidWriteShardRange(object, 1, ranges[0].Size) || ValidWriteShardRange(object, 0, ranges[0].Size-1) {
		t.Fatal("partial aead record accepted")
	}
}

func TestWriteShardRangesRejectInvalidObjects(t *testing.T) {
	for _, object := range []ContentObject{{}, {LogicalSize: 1, StoredSize: 1, Encoding: "unknown"}, {LogicalSize: 1, StoredSize: 2, Encoding: PlainEncoding}} {
		if _, err := WriteShardRanges(object); err == nil {
			t.Fatalf("invalid object accepted: %+v", object)
		}
	}
}
