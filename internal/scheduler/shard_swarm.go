package scheduler

import (
	"errors"
	"fmt"
	"time"
)

const ShardSwarmVersion = 2

type ShardSwarmLeg struct {
	From        string `json:"from"`
	To          string `json:"to"`
	Offset      uint64 `json:"offset"`
	Size        uint64 `json:"size"`
	Path        string `json:"path"`
	BPS         uint64 `json:"bps"`
	SourceEpoch uint64 `json:"source_epoch"`
}

type ShardSwarmPlan struct {
	Version          int             `json:"version"`
	ObjectID         string          `json:"object_id"`
	SourceEpoch      uint64          `json:"source_epoch"`
	Legs             []ShardSwarmLeg `json:"legs"`
	ExpiresAt        time.Time       `json:"expires_at"`
	EstimatedSeconds float64         `json:"estimated_seconds"`
}

// PlanShardSwarmAt assigns each range to exactly one client ingress, then
// completes every replica from peers that hold the range. The client uploads
// each byte once; duplicate copies come from node-to-node legs.
func PlanShardSwarmAt(network *ShardRecoveryNetwork, input ShardRecoveryInput, epoch uint64, now time.Time) (*ShardSwarmPlan, error) {
	if epoch == 0 || input.ObjectID == "" || len(input.Targets) < 2 || len(input.Shards) < 2 || len(input.Sources) != 1 || input.Sources[0].ID != "client" || len(input.AvoidPaths) > 0 {
		return nil, errors.New("initial shard swarm needs a client source, at least two targets and two ranges")
	}
	if network == nil || network.Transfer == nil || network.Transfer.Origin != "client" {
		return nil, errors.New("initial shard swarm requires a client transfer network")
	}
	if _, err := validateShardInput(input, now); err != nil {
		return nil, err
	}
	clientNetwork := *network.Transfer
	clientNetwork.Links = nil
	for _, link := range network.Transfer.Links {
		if link.From == "client" {
			clientNetwork.Links = append(clientNetwork.Links, link)
		}
	}
	clientOnly := &ShardRecoveryNetwork{Transfer: &clientNetwork, Relay: network.Relay}
	filtered, err := filteredShardNetwork(clientOnly, nil, now)
	if err != nil {
		return nil, err
	}
	legs, available, roots, err := assignClientShards(clientOnly, input, now)
	if err != nil {
		return nil, err
	}
	if len(roots) < 2 {
		return nil, errors.New("initial shard swarm requires multiple client ingress nodes")
	}
	for _, target := range input.Targets {
		var missing []ByteRange
		for _, r := range input.Shards {
			if !sourceOffers(ShardSource{Available: available[target]}, r.Offset, r.Size) {
				missing = append(missing, r)
			}
		}
		if len(missing) == 0 {
			continue
		}
		var sources []ShardSource
		for _, source := range input.Targets {
			if source != target && len(available[source]) > 0 {
				sources = append(sources, ShardSource{ID: source, Available: available[source]})
			}
		}
		remote, remoteErr := PlanShardRecoveryAt(network, ShardRecoveryInput{ObjectID: input.ObjectID, Targets: []string{target}, Sources: sources, Shards: missing}, now)
		if remoteErr != nil {
			return nil, remoteErr
		}
		for _, leg := range remote.Legs {
			legs = append(legs, ShardSwarmLeg{From: leg.From, To: leg.To, Offset: leg.Offset, Size: leg.Size, Path: leg.Path, BPS: leg.BPS, SourceEpoch: epoch})
		}
	}
	plan := &ShardSwarmPlan{Version: ShardSwarmVersion, ObjectID: input.ObjectID, SourceEpoch: epoch, Legs: legs, ExpiresAt: now.Add(time.Duration(filtered.PlanTTLSeconds) * time.Second)}
	plan.EstimatedSeconds = estimateSwarmDuration(legs)
	if plan.EstimatedSeconds <= 0 || plan.EstimatedSeconds > float64(filtered.PlanTTLSeconds) {
		return nil, fmt.Errorf("initial shard swarm exceeds the accepted deadline: %.3f>%d", plan.EstimatedSeconds, filtered.PlanTTLSeconds)
	}
	if err := ValidateShardSwarmPlan(network, input, plan, now); err != nil {
		return nil, err
	}
	return plan, nil
}

// Client distribution is intentionally not the recovery planner: recovery copies
// every range to every target, while initial upload must not duplicate client bytes.
func assignClientShards(network *ShardRecoveryNetwork, input ShardRecoveryInput, now time.Time) ([]ShardSwarmLeg, map[string][]ByteRange, map[string]bool, error) {
	available := map[string][]ByteRange{}
	roots := map[string]bool{}
	assigned := map[string]uint64{}
	var legs []ShardSwarmLeg
	for _, r := range input.Shards {
		var selected string
		var selectedLink *LinkObservation
		var selectedFinish float64
		for _, target := range input.Targets {
			link := usableLink(network.Transfer, "client", target, "", now)
			if link == nil {
				continue
			}
			rate := shardLinkRate(network, link, "client", target)
			if rate == 0 {
				continue
			}
			finish := float64(assigned[target]+r.Size) / float64(rate)
			if selectedLink == nil || finish < selectedFinish || finish == selectedFinish && target < selected {
				selected, selectedLink, selectedFinish = target, link, finish
			}
		}
		if selectedLink == nil {
			return nil, nil, nil, fmt.Errorf("no budgeted client ingress reaches offset %d", r.Offset)
		}
		legs = append(legs, ShardSwarmLeg{From: "client", To: selected, Offset: r.Offset, Size: r.Size, Path: selectedLink.Path})
		available[selected] = append(available[selected], r)
		roots[selected] = true
		assigned[selected] += r.Size
	}
	if !allocateSwarmClientRates(network, legs) {
		return nil, nil, nil, errors.New("initial client shard distribution exceeds directional budgets")
	}
	return legs, available, roots, nil
}

func allocateSwarmClientRates(network *ShardRecoveryNetwork, legs []ShardSwarmLeg) bool {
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

func estimateSwarmDuration(legs []ShardSwarmLeg) float64 {
	seconds := 0.0
	pairSeconds := map[string]float64{}
	for _, leg := range legs {
		pair := leg.From + "\x00" + leg.To + "\x00" + leg.Path
		pairSeconds[pair] += float64(leg.Size) / float64(leg.BPS)
	}
	for _, value := range pairSeconds {
		if value > seconds {
			seconds = value
		}
	}
	return seconds
}

func ValidateShardSwarmPlan(network *ShardRecoveryNetwork, input ShardRecoveryInput, plan *ShardSwarmPlan, now time.Time) error {
	if plan == nil || plan.Version != ShardSwarmVersion || plan.ObjectID != input.ObjectID || plan.SourceEpoch == 0 || len(input.Targets) < 2 || len(input.Shards) < 2 {
		return errors.New("invalid initial shard swarm plan geometry")
	}
	clientAssigned := map[string][]ByteRange{}
	roots := map[string]bool{}
	for _, leg := range plan.Legs {
		if leg.From == "client" {
			if leg.SourceEpoch != 0 {
				return errors.New("client shard leg has a source epoch")
			}
			clientAssigned[leg.To] = append(clientAssigned[leg.To], ByteRange{Offset: leg.Offset, Size: leg.Size})
			roots[leg.To] = true
		} else if leg.SourceEpoch != plan.SourceEpoch {
			return errors.New("initial node shard leg has the wrong source epoch")
		}
	}
	if len(roots) < 2 {
		return errors.New("initial shard swarm requires multiple client ingress nodes")
	}
	// The client source covers only its assigned ranges; node sources cover
	// exactly what they received from the client.
	var clientSource ShardSource
	for _, source := range input.Sources {
		if source.ID == "client" {
			clientSource = source
		}
	}
	sources := []ShardSource{clientSource}
	for _, id := range input.Targets {
		if len(clientAssigned[id]) > 0 {
			sources = append(sources, ShardSource{ID: id, Available: clientAssigned[id]})
		}
	}
	var recoveryLegs []ShardLeg
	for _, leg := range plan.Legs {
		recoveryLegs = append(recoveryLegs, ShardLeg{From: leg.From, To: leg.To, Offset: leg.Offset, Size: leg.Size, Path: leg.Path, BPS: leg.BPS})
	}
	recoveryPlan := &ShardRecoveryPlan{Version: ShardRecoveryVersion, ObjectID: plan.ObjectID, Legs: recoveryLegs, ExpiresAt: plan.ExpiresAt, EstimatedSeconds: plan.EstimatedSeconds}
	if err := ValidateShardRecoveryPlan(network, ShardRecoveryInput{ObjectID: input.ObjectID, Targets: input.Targets, Sources: sources, Shards: input.Shards}, recoveryPlan, now); err != nil {
		return err
	}
	for _, r := range input.Shards {
		count := 0
		for _, leg := range plan.Legs {
			if leg.From == "client" && leg.Offset == r.Offset && leg.Size == r.Size {
				count++
			}
		}
		if count != 1 {
			return fmt.Errorf("client range offset=%d size=%d has %d assignments", r.Offset, r.Size, count)
		}
	}
	return nil
}
