use serde::Deserialize;

use crate::analyzers::artifact_policy::Rule;

use super::{CONFIG, TOOL, every};

pub(super) const JAVA_KAFKA_REWIND: Rule = rule(
    "java-kafka-retried-commit-rewinds-partition-offset",
    "Kafka retries an older offset after a newer commit succeeds",
    "https://kafka.apache.org/39/javadoc/org/apache/kafka/clients/consumer/KafkaConsumer.html",
);
pub(super) const JAVA_KAFKA_POLL_LEASE: Rule = rule(
    "java-kafka-processing-exceeds-poll-lease",
    "Kafka consumer loses its assignment while processing a batch",
    "https://kafka.apache.org/documentation/#consumerconfigs_max.poll.interval.ms",
);
pub(super) const GO_KAFKA_FRONTIER: Rule = rule(
    "go-kafka-commit-skips-unfinished-record",
    "Kafka commit advances past Go consumer work that is unfinished",
    "https://pkg.go.dev/github.com/twmb/franz-go/pkg/kgo#Client.CommitRecords",
);
pub(super) const RUST_KAFKA_FRONTIER: Rule = rule(
    "rust-rdkafka-commit-skips-unfinished-record",
    "rdkafka commit advances past unfinished work",
    "https://docs.rs/rdkafka/latest/rdkafka/consumer/trait.Consumer.html#tymethod.commit_message",
);
pub(super) const GO_JETSTREAM_ACK: Rule = rule(
    "go-jetstream-ack-precedes-required-durable-effect",
    "JetStream acknowledges delivery before the required effect commits",
    "https://docs.nats.io/using-nats/developer/develop_jetstream/consumers",
);

const fn rule(id: &'static str, title: &'static str, reference: &'static str) -> Rule {
    Rule {
        id,
        title,
        reference,
        category: "correctness",
        subcategory: "reliability.event-delivery",
        tool: TOOL,
        enabled_by: CONFIG,
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(in crate::analyzers::ecosystem_contracts) enum KafkaClient {
    GoFranz,
    RustRdkafka,
}

#[derive(Deserialize)]
#[serde(
    tag = "contract",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(in crate::analyzers::ecosystem_contracts) enum Messaging {
    KafkaRetryRewind {
        same_consumer_partition: Option<bool>,
        monotonic_commit_required: Option<bool>,
        failed_earlier_offset_retried: Option<bool>,
        last_committed_offset_before_retry: Option<u64>,
        accepted_retry_offset: Option<u64>,
    },
    KafkaPollLease {
        same_consumer_profile: Option<bool>,
        measured_batch_work_ms: Option<u64>,
        effective_poll_lease_ms: Option<u64>,
        poll_lease_caused_assignment_loss: Option<bool>,
    },
    KafkaCommitFrontier {
        client: KafkaClient,
        same_consumer_partition: Option<bool>,
        completion_contract_applies: Option<bool>,
        unfinished_record_skipped: Option<bool>,
        contiguous_completed_next_offset: Option<u64>,
        accepted_committed_next_offset: Option<u64>,
    },
    JetstreamAck {
        same_delivery_and_effect: Option<bool>,
        effect_required_before_ack: Option<bool>,
        ack_confirmed: Option<bool>,
        effect_committed_before_ack: Option<bool>,
        durable_handoff_before_ack: Option<bool>,
    },
}

impl Messaging {
    pub(super) fn rule(&self) -> &'static Rule {
        match self {
            Self::KafkaRetryRewind { .. } => &JAVA_KAFKA_REWIND,
            Self::KafkaPollLease { .. } => &JAVA_KAFKA_POLL_LEASE,
            Self::KafkaCommitFrontier {
                client: KafkaClient::GoFranz,
                ..
            } => &GO_KAFKA_FRONTIER,
            Self::KafkaCommitFrontier {
                client: KafkaClient::RustRdkafka,
                ..
            } => &RUST_KAFKA_FRONTIER,
            Self::JetstreamAck { .. } => &GO_JETSTREAM_ACK,
        }
    }

    pub(super) fn verdict(&self) -> Option<bool> {
        match self {
            Self::KafkaRetryRewind {
                same_consumer_partition,
                monotonic_commit_required,
                failed_earlier_offset_retried,
                last_committed_offset_before_retry,
                accepted_retry_offset,
            } => every([
                *same_consumer_partition,
                *monotonic_commit_required,
                *failed_earlier_offset_retried,
                accepted_retry_offset
                    .zip(*last_committed_offset_before_retry)
                    .map(|(retry, previous)| retry < previous),
            ]),
            Self::KafkaPollLease {
                same_consumer_profile,
                measured_batch_work_ms,
                effective_poll_lease_ms,
                poll_lease_caused_assignment_loss,
            } => every([
                *same_consumer_profile,
                *poll_lease_caused_assignment_loss,
                measured_batch_work_ms
                    .zip(*effective_poll_lease_ms)
                    .map(|(work, lease)| work > lease),
            ]),
            Self::KafkaCommitFrontier {
                same_consumer_partition,
                completion_contract_applies,
                unfinished_record_skipped,
                contiguous_completed_next_offset,
                accepted_committed_next_offset,
                ..
            } => every([
                *same_consumer_partition,
                *completion_contract_applies,
                *unfinished_record_skipped,
                accepted_committed_next_offset
                    .zip(*contiguous_completed_next_offset)
                    .map(|(commit, completed)| commit > completed),
            ]),
            Self::JetstreamAck {
                same_delivery_and_effect,
                effect_required_before_ack,
                ack_confirmed,
                effect_committed_before_ack,
                durable_handoff_before_ack,
            } => every([
                *same_delivery_and_effect,
                *effect_required_before_ack,
                *ack_confirmed,
                effect_committed_before_ack.map(|completed| !completed),
                durable_handoff_before_ack.map(|handed_off| !handed_off),
            ]),
        }
    }

    pub(super) fn message(&self) -> &'static str {
        match self {
            Self::KafkaRetryRewind { .. } => {
                "A retry for this partition commits an older offset after a newer one has succeeded. Skip stale retries or coordinate a monotonic commit frontier."
            }
            Self::KafkaPollLease { .. } => {
                "Processing exceeds the effective interval between polls and the consumer loses its assignment. Bound each batch or keep polling with a verified worker strategy."
            }
            Self::KafkaCommitFrontier { .. } => {
                "The broker's committed offset advances past unfinished work in this partition. Commit only the contiguous completed prefix so the remaining record can be retried."
            }
            Self::JetstreamAck { .. } => {
                "JetStream confirms this acknowledgement before either the required effect commits or a durable handoff occurs. Acknowledge after one of those boundaries."
            }
        }
    }
}
