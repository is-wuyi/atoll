package scheduler

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"time"
)

const ShardRecoveryVersion = 1

type ByteRange struct {
	Offset uint64 `json:"offset"`
	Size   uint64 `json:"size"`
}

type ShardSource struct {
	ID        string      `json:"id"`
	Available []ByteRange `json:"available"`
}

type ShardRecoveryNetwork struct {
	Transfer *TransferNetwork   `json:"transfer"`
	Relay    *EndpointBandwidth `json:"relay,omitempty"`
}

type ShardRecoveryInput struct {
	ObjectID   string        `json:"object_id"`
	Targets    []string      `json:"targets"`
	Sources    []ShardSource `json:"sources"`
	Shards     []ByteRange   `json:"shards"`
	AvoidPaths []string      `json:"avoid_paths,omitempty"`
}

type ShardLeg struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Offset uint64 `json:"offset"`
	Size   uint64 `json:"size"`
	Path   string `json:"path"`
	BPS    uint64 `json:"bps"`
}

type ShardRecoveryPlan struct {
	Version          int        `json:"version"`
	ObjectID         string     `json:"object_id"`
	Legs             []ShardLeg `json:"legs"`
	ExpiresAt        time.Time  `json:"expires_at"`
	EstimatedSeconds float64    `json:"estimated_seconds"`
}

func rangeContains(outer ByteRange, offset, size uint64) bool {
	return offset >= outer.Offset && size <= outer.Size && offset-outer.Offset <= outer.Size-size
}

func sourceOffers(source ShardSource, offset, size uint64) bool {
	for _, available := range source.Available {
		if rangeContains(available, offset, size) {
			return true
		}
	}
	return false
}

func validateShardInput(input ShardRecoveryInput, now time.Time) (uint64, error) {
	if input.ObjectID == "" || len(input.ObjectID) > 128 || now.IsZero() || len(input.Targets) == 0 || len(input.Targets) > 32 || len(input.Sources) == 0 || len(input.Sources) > 33 || len(input.Shards) == 0 || len(input.Shards) > 4096 || len(input.Targets)*len(input.Shards) > 65536 {
		return 0, errors.New("invalid shard recovery limits")
	}
	if len(input.AvoidPaths) > 0 && (len(input.AvoidPaths) != 1 || input.AvoidPaths[0] != TransferDirect) {
		return 0, errors.New("invalid shard recovery path exclusion")
	}
	seen := map[string]bool{}
	for _, id := range input.Targets {
		if id == "" || seen[id] {
			return 0, errors.New("invalid shard recovery target")
		}
		seen[id] = true
	}
	seen = map[string]bool{}
	for _, source := range input.Sources {
		if source.ID == "" || seen[source.ID] || len(source.Available) == 0 {
			return 0, errors.New("invalid shard recovery source")
		}
		seen[source.ID] = true
	}
	var end uint64
	for i, shard := range input.Shards {
		if shard.Size == 0 || i > 0 && shard.Offset < end || shard.Offset > ^uint64(0)-shard.Size {
			return 0, errors.New("shard ranges must be ordered and non-overlapping")
		}
		end = shard.Offset + shard.Size
	}
	total := uint64(0)
	for range input.Shards {
		if end > total {
			total = end
		}
	}
	for _, source := range input.Sources {
		intervals := append([]ByteRange(nil), source.Available...)
		sort.Slice(intervals, func(i, j int) bool { return intervals[i].Offset < intervals[j].Offset })
		var end uint64
		for i, r := range intervals {
			if r.Size == 0 || r.Offset > total || r.Size > total-r.Offset || i > 0 && r.Offset < end {
				return 0, errors.New("invalid source coverage")
			}
			end = r.Offset + r.Size
		}
	}
	return total, nil
}

func filteredShardNetwork(network *ShardRecoveryNetwork, avoid []string, now time.Time) (*TransferNetwork, error) {
	if network == nil || network.Transfer == nil {
		return nil, errors.New("missing shard transfer network")
	}
	copy := *network.Transfer
	if len(avoid) == 1 {
		copy.Links = nil
		for _, link := range network.Transfer.Links {
			if link.Path != avoid[0] {
				copy.Links = append(copy.Links, link)
			}
		}
	}
	if err := validateTransferNetwork(&copy, now); err != nil {
		return nil, err
	}
	indexTransferNetwork(&copy, now)
	return &copy, nil
}

func validRelay(relay *EndpointBandwidth) bool {
	return relay != nil && relay.ID != "" && relay.UploadBPS > 0 && relay.DownloadBPS > 0 && relay.InFlightUploadBPS <= relay.UploadBPS && relay.InFlightDownloadBPS <= relay.DownloadBPS && relay.MaxConcurrent >= 1 && relay.MaxConcurrent <= 32
}

func shardLinkRate(network *ShardRecoveryNetwork, link *LinkObservation, from, to string) uint64 {
	endpoints := endpointIndex(network.Transfer)
	rate := transferRate(link, endpoints[from], endpoints[to])
	if rate > 0 && link.Path == TransferRelay {
		if !validRelay(network.Relay) {
			return 0
		}
		up, down := availableBandwidth(*network.Relay)
		rate = min(rate, up, down)
	}
	return rate
}

func allocateShardRates(network *ShardRecoveryNetwork, legs []ShardLeg) bool {
	endpoints := endpointIndex(network.Transfer)
	out, in := map[string]int{}, map[string]int{}
	relayPairs := map[string]bool{}
	seenPairs := map[string]bool{}
	for _, leg := range legs {
		pair := leg.From + "\x00" + leg.To + "\x00" + leg.Path
		if seenPairs[pair] {
			continue
		}
		seenPairs[pair] = true
		out[leg.From]++
		in[leg.To]++
		if leg.Path == TransferRelay {
			if !validRelay(network.Relay) {
				return false
			}
			relayPairs[pair] = true
		}
	}
	relayOut, relayIn := len(relayPairs), len(relayPairs)
	for i := range legs {
		leg := &legs[i]
		from, to := endpoints[leg.From], endpoints[leg.To]
		if out[leg.From] > min(network.Transfer.MaxConcurrent, from.MaxConcurrent) || in[leg.To] > min(network.Transfer.MaxConcurrent, to.MaxConcurrent) {
			return false
		}
		if leg.Path == TransferRelay && (relayOut > min(network.Transfer.MaxConcurrent, network.Relay.MaxConcurrent) || relayIn > min(network.Transfer.MaxConcurrent, network.Relay.MaxConcurrent)) {
			return false
		}
		up, _ := availableBandwidth(from)
		_, down := availableBandwidth(to)
		leg.BPS = min(up/uint64(max(out[leg.From], from.MaxConcurrent)), down/uint64(max(in[leg.To], to.MaxConcurrent)))
		if leg.Path == TransferRelay {
			relayUp, relayDown := availableBandwidth(*network.Relay)
			leg.BPS = min(leg.BPS, relayUp/uint64(max(relayOut, network.Relay.MaxConcurrent)), relayDown/uint64(max(relayIn, network.Relay.MaxConcurrent)))
		}
		if leg.BPS == 0 {
			return false
		}
	}
	return true
}

func estimateShardDuration(legs []ShardLeg) float64 {
	finish := map[string]float64{}
	longest := 0.0
	for _, leg := range legs {
		pair := leg.From + "\x00" + leg.To + "\x00" + leg.Path
		seconds := float64(leg.Size) / float64(leg.BPS)
		finish[pair] += seconds
		longest = math.Max(longest, seconds)
	}
	for _, seconds := range finish {
		longest = math.Max(longest, seconds)
	}
	return longest
}

func PlanShardRecoveryAt(network *ShardRecoveryNetwork, input ShardRecoveryInput, now time.Time) (*ShardRecoveryPlan, error) {
	if _, err := validateShardInput(input, now); err != nil {
		return nil, err
	}
	filtered, err := filteredShardNetwork(network, input.AvoidPaths, now)
	if err != nil {
		return nil, err
	}
	plan := &ShardRecoveryPlan{Version: ShardRecoveryVersion, ObjectID: input.ObjectID, ExpiresAt: now.Add(time.Duration(filtered.PlanTTLSeconds) * time.Second)}
	targets := append([]string(nil), input.Targets...)
	sort.Strings(targets)
	assigned := map[string]uint64{}
	for _, target := range targets {
		for _, shard := range input.Shards {
			var selectedSource string
			var selectedLink *LinkObservation
			var selectedFinish float64
			for _, source := range input.Sources {
				if source.ID == target || !sourceOffers(source, shard.Offset, shard.Size) {
					continue
				}
				link := usableLink(filtered, source.ID, target, "", now)
				if link == nil {
					continue
				}
				rate := shardLinkRate(&ShardRecoveryNetwork{Transfer: filtered, Relay: network.Relay}, link, source.ID, target)
				if rate == 0 {
					continue
				}
				finish := float64(assigned[source.ID]+shard.Size) / float64(rate)
				if selectedLink == nil || finish < selectedFinish || finish == selectedFinish && source.ID < selectedSource {
					selectedSource, selectedLink, selectedFinish = source.ID, link, finish
				}
			}
			if selectedLink == nil {
				return nil, fmt.Errorf("no budgeted shard source reaches %s at offset %d", target, shard.Offset)
			}
			plan.Legs = append(plan.Legs, ShardLeg{From: selectedSource, To: target, Offset: shard.Offset, Size: shard.Size, Path: selectedLink.Path})
			assigned[selectedSource] += shard.Size
		}
	}
	if !allocateShardRates(&ShardRecoveryNetwork{Transfer: filtered, Relay: network.Relay}, plan.Legs) {
		return nil, errors.New("shard recovery exceeds directional budgets")
	}
	plan.EstimatedSeconds = estimateShardDuration(plan.Legs)
	if plan.EstimatedSeconds > float64(filtered.PlanTTLSeconds) {
		return nil, fmt.Errorf("shard recovery exceeds the accepted deadline: %.3f>%d", plan.EstimatedSeconds, filtered.PlanTTLSeconds)
	}
	if err := ValidateShardRecoveryPlan(&ShardRecoveryNetwork{Transfer: filtered, Relay: network.Relay}, input, plan, now); err != nil {
		return nil, err
	}
	return plan, nil
}

func ValidateShardRecoveryPlan(network *ShardRecoveryNetwork, input ShardRecoveryInput, plan *ShardRecoveryPlan, now time.Time) error {
	if _, err := validateShardInput(input, now); err != nil {
		return err
	}
	filtered, err := filteredShardNetwork(network, input.AvoidPaths, now)
	if err != nil {
		return err
	}
	if plan == nil || plan.Version != ShardRecoveryVersion || plan.ObjectID != input.ObjectID || len(plan.Legs) != len(input.Targets)*len(input.Shards) || !plan.ExpiresAt.Equal(now.Add(time.Duration(filtered.PlanTTLSeconds)*time.Second)) || !finiteNonNeg(plan.EstimatedSeconds) {
		return errors.New("invalid shard recovery plan geometry")
	}
	expected := map[string]int{}
	for _, leg := range plan.Legs {
		key := fmt.Sprintf("%s/%d", leg.To, leg.Offset)
		if expected[key] != 0 || !stringMember(input.Targets, leg.To) || leg.From == leg.To || leg.Size == 0 || !transferPath(leg.Path) {
			return errors.New("duplicate or invalid shard leg")
		}
		expected[key] = 1
		found := false
		for _, candidate := range input.Shards {
			if candidate.Offset == leg.Offset && candidate.Size == leg.Size {
				found = true
				break
			}
		}
		if !found {
			return errors.New("shard leg differs from accepted geometry")
		}
		sourceFound := false
		for _, source := range input.Sources {
			if source.ID == leg.From && sourceOffers(source, leg.Offset, leg.Size) {
				sourceFound = true
				break
			}
		}
		if !sourceFound || usableLink(filtered, leg.From, leg.To, leg.Path, now) == nil {
			return errors.New("invalid shard source or stale path")
		}
		if leg.Path == TransferRelay && !validRelay(network.Relay) {
			return errors.New("circuit shard has no relay budget")
		}
	}
	for _, target := range input.Targets {
		for _, shard := range input.Shards {
			key := fmt.Sprintf("%s/%d", target, shard.Offset)
			if expected[key] != 1 {
				return errors.New("shard target has a gap or overlap")
			}
		}
	}
	authorized := append([]ShardLeg(nil), plan.Legs...)
	if !allocateShardRates(&ShardRecoveryNetwork{Transfer: filtered, Relay: network.Relay}, authorized) {
		return errors.New("shard recovery exceeds directional budgets")
	}
	for i := range plan.Legs {
		if plan.Legs[i].BPS != authorized[i].BPS {
			return errors.New("shard leg exceeds authorized rate")
		}
	}
	if plan.EstimatedSeconds != estimateShardDuration(authorized) {
		return errors.New("shard recovery estimate differs from authorized rates")
	}
	return nil
}
