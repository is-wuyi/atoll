package types

import "testing"

func TestWriteShardRecoveryRequiresWholeAEADRecords(t *testing.T) {
	req, plan := shardRecoveryTypeFixture()
	logical := int64(AeadRecordPlaintext + 10)
	stored, err := AeadStoredSize(logical)
	if err != nil {
		t.Fatal(err)
	}
	req.LogicalSize, req.StoredSize, req.Encoding = logical, stored, AeadRecordEncoding
	plan.Object.LogicalSize, plan.Object.StoredSize, plan.Object.Encoding = logical, stored, AeadRecordEncoding
	plan.Recovery.Shards.Legs = []WriteShardLeg{
		{FromNodeID: 0, ToNodeID: 2, Offset: 0, Size: AeadRecordPlaintext + AeadRecordOverhead, Path: "circuit", BPS: 1},
		{FromNodeID: 1, ToNodeID: 2, Offset: AeadRecordPlaintext + AeadRecordOverhead, Size: 10 + AeadRecordOverhead, Path: "circuit", BPS: 1},
	}
	if err := ValidateWriteChunkPlan(req, plan); err != nil {
		t.Fatalf("whole AEAD records rejected: %v", err)
	}
	plan.Recovery.Shards.Legs[0].Size--
	if err := ValidateWriteChunkPlan(req, plan); err == nil {
		t.Fatal("partial AEAD record accepted")
	}
}
