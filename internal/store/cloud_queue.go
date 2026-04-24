package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

const (
	cloudQueueStream    = "profiler:cloud:queue"
	cloudConsumerGroup  = "profiler-workers"
	cloudConsumerName   = "worker-0"
	cloudBackoffKey     = "profiler:cloud:backoff"
	cloudDedupKeyPrefix = "profiler:cloud:dedup:"
	cloudDedupTTL       = 30 * time.Minute
)

// CloudLookupJob is a unit of work for the background cloud worker.
type CloudLookupJob struct {
	MAC             string `json:"mac"`
	DHCPFingerprint string `json:"dhcp_fingerprint,omitempty"`
	DHCPVendor      string `json:"dhcp_vendor,omitempty"`
	Hostname        string `json:"hostname,omitempty"`
	FPHash          int32  `json:"fp_hash,omitempty"`
	RetryCount      int    `json:"retry_count,omitempty"`
}

// CloudQueueMessage wraps a job with its stream message ID for ACK.
type CloudQueueMessage struct {
	ID  string
	Job CloudLookupJob
}

// RedisCloudQueue manages the Fingerbank cloud lookup work queue.
type RedisCloudQueue struct {
	client *redis.Client
}

// NewRedisCloudQueue creates a RedisCloudQueue and initialises the consumer group.
// Call this once at startup.
func NewRedisCloudQueue(client *redis.Client) (*RedisCloudQueue, error) {
	q := &RedisCloudQueue{client: client}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// MKSTREAM creates the stream if it doesn't exist.
	// BUSYGROUP means the group already exists — that's fine.
	err := client.XGroupCreateMkStream(ctx, cloudQueueStream, cloudConsumerGroup, "$").Err()
	if err != nil && err.Error() != "BUSYGROUP Consumer Group name already exists" {
		return nil, fmt.Errorf("cloud queue: init consumer group: %w", err)
	}
	return q, nil
}

// dedupKey returns the Redis key used to deduplicate jobs by MAC+fp_hash.
func dedupKey(mac string, fpHash int32) string {
	return fmt.Sprintf("%s%s:%d", cloudDedupKeyPrefix, mac, fpHash)
}

// EnqueueCloudLookup adds a job to the stream unless an identical one is already
// in-flight (same MAC + fp_hash). Returns true if enqueued, false if deduped.
func (q *RedisCloudQueue) EnqueueCloudLookup(ctx context.Context, job CloudLookupJob) (bool, error) {
	// Dedup: NX = only set if not exists.
	key := dedupKey(job.MAC, job.FPHash)
	set, err := q.client.SetNX(ctx, key, "1", cloudDedupTTL).Result()
	if err != nil {
		return false, fmt.Errorf("cloud queue: dedup check: %w", err)
	}
	if !set {
		// Already queued or recently processed.
		return false, nil
	}

	data, err := json.Marshal(job)
	if err != nil {
		// Roll back dedup key so it can be retried.
		_ = q.client.Del(ctx, key).Err()
		return false, fmt.Errorf("cloud queue: marshal job: %w", err)
	}

	_, err = q.client.XAdd(ctx, &redis.XAddArgs{
		Stream: cloudQueueStream,
		Values: map[string]any{"job": string(data)},
	}).Result()
	if err != nil {
		_ = q.client.Del(ctx, key).Err()
		return false, fmt.Errorf("cloud queue: xadd: %w", err)
	}
	return true, nil
}

// DeleteDedupKey removes the dedup lock for a job, so a future re-enqueue can proceed.
func (q *RedisCloudQueue) DeleteDedupKey(ctx context.Context, mac string, fpHash int32) {
	_ = q.client.Del(ctx, dedupKey(mac, fpHash)).Err()
}

// ConsumeCloudLookups reads up to count pending messages from the stream.
// Blocks up to blockDur waiting for new messages.
func (q *RedisCloudQueue) ConsumeCloudLookups(ctx context.Context, count int64, blockDur time.Duration) ([]CloudQueueMessage, error) {
	streams, err := q.client.XReadGroup(ctx, &redis.XReadGroupArgs{
		Group:    cloudConsumerGroup,
		Consumer: cloudConsumerName,
		Streams:  []string{cloudQueueStream, ">"},
		Count:    count,
		Block:    blockDur,
	}).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, nil // timeout, no messages
		}
		return nil, fmt.Errorf("cloud queue: xreadgroup: %w", err)
	}

	var msgs []CloudQueueMessage
	for _, stream := range streams {
		for _, msg := range stream.Messages {
			raw, ok := msg.Values["job"].(string)
			if !ok {
				continue
			}
			var job CloudLookupJob
			if err := json.Unmarshal([]byte(raw), &job); err != nil {
				continue
			}
			msgs = append(msgs, CloudQueueMessage{ID: msg.ID, Job: job})
		}
	}
	return msgs, nil
}

// AckCloudLookup acknowledges a message, removing it from the PEL.
func (q *RedisCloudQueue) AckCloudLookup(ctx context.Context, msgID string) error {
	return q.client.XAck(ctx, cloudQueueStream, cloudConsumerGroup, msgID).Err()
}

// ReclaimStuckMessages claims messages that have been idle for longer than idleTime
// and re-delivers them to this consumer (crash recovery).
func (q *RedisCloudQueue) ReclaimStuckMessages(ctx context.Context, idleTime time.Duration) ([]CloudQueueMessage, error) {
	result, _, err := q.client.XAutoClaim(ctx, &redis.XAutoClaimArgs{
		Stream:   cloudQueueStream,
		Group:    cloudConsumerGroup,
		Consumer: cloudConsumerName,
		MinIdle:  idleTime,
		Start:    "0-0",
		Count:    10,
	}).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, nil
		}
		return nil, fmt.Errorf("cloud queue: xautoclaim: %w", err)
	}

	var msgs []CloudQueueMessage
	for _, msg := range result {
		raw, ok := msg.Values["job"].(string)
		if !ok {
			continue
		}
		var job CloudLookupJob
		if err := json.Unmarshal([]byte(raw), &job); err != nil {
			continue
		}
		msgs = append(msgs, CloudQueueMessage{ID: msg.ID, Job: job})
	}
	return msgs, nil
}

// UpdateJobInStream re-adds a job with updated fields (e.g. incremented RetryCount).
// The old message must be ACKed by the caller afterward, since streams are immutable.
func (q *RedisCloudQueue) RequeueJob(ctx context.Context, job CloudLookupJob, oldMsgID string) error {
	data, err := json.Marshal(job)
	if err != nil {
		return fmt.Errorf("cloud queue: marshal job: %w", err)
	}
	pipe := q.client.TxPipeline()
	pipe.XAck(ctx, cloudQueueStream, cloudConsumerGroup, oldMsgID)
	pipe.XAdd(ctx, &redis.XAddArgs{
		Stream: cloudQueueStream,
		Values: map[string]any{"job": string(data)},
	})
	_, err = pipe.Exec(ctx)
	return err
}

// MarkBackoff sets a backoff flag that instructs the worker to pause.
// If the flag already exists it is NOT overwritten (NX semantics) to avoid
// extending an existing backoff.
func (q *RedisCloudQueue) MarkBackoff(ctx context.Context, dur time.Duration) error {
	q.client.SetNX(ctx, cloudBackoffKey, "1", dur)
	return nil
}

// BackoffRemaining returns how long the backoff has left, or 0 if not in backoff.
func (q *RedisCloudQueue) BackoffRemaining(ctx context.Context) time.Duration {
	ttl, err := q.client.TTL(ctx, cloudBackoffKey).Result()
	if err != nil || ttl <= 0 {
		return 0
	}
	return ttl
}
