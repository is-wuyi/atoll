package types

import "errors"

const writePlainShardSize = 64 << 10

type WriteShardRange struct {
	Offset int64 `json:"offset"`
	Size   int64 `json:"size"`
}

func WriteShardRanges(object ContentObject) ([]WriteShardRange, error) {
	if object.LogicalSize <= 0 || object.StoredSize <= 0 {
		return nil, errors.New("shard object must be nonempty")
	}
	if err := ValidateChunkGeometry(object.Encoding, object.LogicalSize, object.StoredSize); err != nil {
		return nil, err
	}
	var out []WriteShardRange
	switch object.Encoding {
	case PlainEncoding:
		for offset := int64(0); offset < object.StoredSize; {
			size := min(int64(writePlainShardSize), object.StoredSize-offset)
			out = append(out, WriteShardRange{Offset: offset, Size: size})
			offset += size
		}
	case AeadRecordEncoding:
		count, err := AeadRecordCount(object.LogicalSize)
		if err != nil {
			return nil, err
		}
		for i := 0; i < count; i++ {
			offset, size, _, err := AeadRecordExtent(i, object.LogicalSize)
			if err != nil {
				return nil, err
			}
			out = append(out, WriteShardRange{Offset: offset, Size: size})
		}
	default:
		return nil, errors.New("unsupported shard object encoding")
	}
	return out, nil
}

func ValidWriteShardRange(object ContentObject, offset, size int64) bool {
	if object.Encoding != AeadRecordEncoding {
		return offset >= 0 && size > 0 && size <= object.StoredSize && offset <= object.StoredSize-size
	}
	count, err := AeadRecordCount(object.LogicalSize)
	if err != nil {
		return false
	}
	for i := 0; i < count; i++ {
		start, length, _, err := AeadRecordExtent(i, object.LogicalSize)
		if err == nil && start == offset && length == size {
			return true
		}
	}
	return false
}
