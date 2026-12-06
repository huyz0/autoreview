# Ecosystem contract evidence

AutoReview selects source rules from resolved API identities and local control flow. For rules that depend on effective configuration, transaction boundaries, route ordering, or worker ownership, supply the conclusions of the build or CI job that established those facts. The scanner reads the artifact and compares revisions. The standard build, lint, validation, and test jobs run independently.

Write evidence to `.autoreview/ecosystem-contracts.json` after checking out the review head. For a custom repository-relative path, set `artifactChecks.ecosystemContractsEvidence` in `.autoreview/config.yaml`. If the configured path is unavailable or the artifact is invalid, the review reports partial coverage. Use a CI-controlled producer and materialize its output after checkout.

```json
{
  "version": 1,
  "base": "<full Git merge base>",
  "head": "<full reviewed Git commit>",
  "producer": "ci:effective-ktor-config",
  "scopes": [
    {
      "module": "gateway",
      "profile": "production",
      "before": [
        {
          "site": {
            "id": "upload-request",
            "at": { "path": "src/Upload.kt", "line": 33 },
            "related": [{ "path": "config/receive.yaml", "line": 8 }]
          },
          "frameworkVersion": "3.3.3",
          "fact": {
            "kind": "ktor-receive",
            "sameServerCall": true,
            "firstReceiveConsumesBody": true,
            "secondReceiveReadsBody": true,
            "effectiveBodyCacheSupportsRepeat": true
          }
        }
      ],
      "after": [
        {
          "site": {
            "id": "upload-request",
            "at": { "path": "src/Upload.kt", "line": 33 }
          },
          "frameworkVersion": "3.3.3",
          "fact": {
            "kind": "ktor-receive",
            "sameServerCall": true,
            "firstReceiveConsumesBody": true,
            "secondReceiveReadsBody": true,
            "effectiveBodyCacheSupportsRepeat": false
          }
        }
      ]
    }
  ]
}
```

Use the same module, profile, and stable site ID on both sides. Include the real source location and related locations on each side, including deleted configuration on the base side. Include existing applicable sites in the baseline so an omitted baseline observation represents a new site. The schema has an 8 MiB limit.

Set an unproved field or an unrecognized framework version to `null`. A missing fact that can affect the verdict yields partial coverage. A known passing control is sufficient when it makes the unsafe combination impossible. A changed framework version also requires comparable evidence before AutoReview can attribute a regression. Findings carry the producer, module, profile, framework version, and Git revisions.

| Fact kind | Required evidence for a finding |
| --- | --- |
| `spring-post-commit` | `synchronous`, `afterCommit`, and `writeUsesCompletedTransaction` are true. Resolve the effective transaction manager and propagation at the write. |
| `jpa-bulk-update` | `bulkTargetsLoadedRowAndReadField` and `sameManagedEntityReadAfterUpdate` are true. `entityRefreshedBeforeRead` is false. An effective clear and reload or a new persistence context makes the same-managed-entity predicate false. |
| `ktor-receive` | `sameServerCall`, `firstReceiveConsumesBody`, and `secondReceiveReadsBody` are true. `effectiveBodyCacheSupportsRepeat` is false for the active plugin and the requested types. |
| `axum-route-layer` | `sameRouter` and `requiresLayer` are true. Numeric `routeOrder` exceeds `layerOrder`. `equivalentProtectionApplied` is false. Record the route's actual protection requirement from application policy. |
| `tokio-resource-timeout` | `timeoutOwnsJoinHandle`, `cleanupOnTimeout`, and `workerCanUseSameResource` are true. `workerStoppedBeforeCleanup` is false. Anchor the observation on the timeout and include the cleanup and worker locations. |

The rule ledgers record source coverage, evidence coverage and standard-tool ownership. [Original ecosystem ledger](ecosystem-rule-roadmap.md) · [Follow-up qualification ledger](ecosystem-rule-follow-up.md)

### Database contract facts

Database observations use `"kind": "database"` and select a contract with
the `contract` field. The same base, head, profile, locations and unresolved
controls apply.

| Contract | Required evidence for a finding |
| --- | --- |
| `hibernate-read-only` | `sameManagedEntity`, `simpleMappedProperty`, `effectivelyReadOnlyAtMutation` and `requiredWriteReliesOnDirtyCheck` are true. |
| `r2dbc-connection` | `transactionActiveInPublisher`, `rawConnectionIsSeparate` and `requiredWriteUsesRawConnection` are true. Obtain connection identity from the effective factory, accounting for transaction-aware proxies. |
| `jooq-outer-context` | `callbackTransactionActive`, `outerAndScopedConnectionsDiffer` and `requiredWriteUsesOuterContext` are true. Account for the actual transaction and connection providers. |
| `exposed-query` | `sameLazyQuery` and `evaluatedAfterOriginalTransactionEnds` are true. `compatibleTransactionActiveAtEvaluation` is false. |
| `go-transaction-pool` | `maxConnections` is one. `samePool`, `transactionHoldsLeaseUntilFollowupFinishes` and `readQueryRequiresAnotherLease` are true. |
| `sqlx-stream-pool` | `maxConnections` is one. `samePool`, `streamHoldsLeaseUntilFollowupFinishes` and `followupRequiresAnotherLease` are true. |
| `diesel-optimistic-write` | `optimisticWriteRequired`, `updateReturnsNoMatchingRow`, `optionalMapsNoRowToNone` and `noneIsReportedAsSuccess` are true. |

### Messaging contract facts

Messaging observations use `"kind": "messaging"`. Collect broker outcomes and
the application's completion or delivery contract for the same partition,
consumer group, workload or acknowledgement. Kafka offsets in these facts
are the next offsets to consume.

| Contract | Required evidence for a finding |
| --- | --- |
| `kafka-retry-rewind` | `sameConsumerPartition`, `monotonicCommitRequired` and `failedEarlierOffsetRetried` are true. The broker's `acceptedRetryOffset` is below `lastCommittedOffsetBeforeRetry`. |
| `kafka-poll-lease` | `sameConsumerProfile` and `pollLeaseCausedAssignmentLoss` are true. `measuredBatchWorkMs` is greater than `effectivePollLeaseMs`. |
| `kafka-commit-frontier` | `client` is `go-franz` or `rust-rdkafka`. `sameConsumerPartition`, `completionContractApplies` and `unfinishedRecordSkipped` are true. `acceptedCommittedNextOffset` exceeds `contiguousCompletedNextOffset`. Resolve the effective commit or store mode. |
| `jetstream-ack` | `sameDeliveryAndEffect`, `effectRequiredBeforeAck` and `ackConfirmed` are true. `effectCommittedBeforeAck` and `durableHandoffBeforeAck` are false. |

### Transport contract facts

Transport observations use `"kind": "transport"`. Include the effective
client or server configuration on both sides and the location tied to
the affected route, RPC, response, stream, or cleanup.

| Contract | Required evidence for a finding |
| --- | --- |
| `jaxrs-committed-status` | `sameResponse`, `streamCommittedBeforeFailure` and `replacementStatusRequiredAndAttempted` are true. `replacementStatusReachedClient` is false. |
| `java-grpc-backpressure` | `sameObserver` and `sendsWhileTransportUnready` are true. `observedPendingMessages` is greater than `pendingMessageBudget`. |
| `ktor-validation` | `sameClientRequestPolicy` and `wrapperExpectedToMapStatus` are true. `rejectedStatus` is a 4xx or 5xx response. The effective `statusOutcome` is `throws-before-mapping` or `reaches-success`. |
| `ktor-engine-deadline` | `sameRequestOperation` and `effectiveEngineAndPluginsResolved` are true. `operationEnforcedDeadline` is false and `observedElapsedMs` exceeds `operationDeadlineMs`. |
| `go-upgraded-connections` | `sameServerAndTrackedConnections`, `shutdownReturnedBeforeCleanup`, `connectionsUpgradedPastServerOwnership` and `upgradedConnectionUsedResourceAfterCleanup` are true. |
| `go-http-retry-body` | `sameRequestAndBody`, `firstAttemptConsumedBody` and `replayRequiredOriginalPayload` are true. `retryRebuiltOrRewoundBody` is false. |
| `tower-retry-deadline` | `sameServiceConfiguration` and `retryRestartsInnerTimer` are true. `observedElapsedMs` is greater than `totalDeadlineMs`. |
| `tonic-remote-deadline` | `sameOutgoingRpc`, `localEndpointTimeoutConfigured` and `remoteDeadlineRequired` are true. `emittedRemoteDeadline` is false. |

### Dispatch and concurrency contract facts

Dispatch observations use `"kind": "dispatch"`. Resolve the work,
binding, receiver, or event-loop dispatch from the same application
profile on both sides of the review.

| Contract | Required evidence for a finding |
| --- | --- |
| `scoped-value-handoff` | `sameScopedKey`, `callerBindingActive`, `executorHandoff` and `workerReadHasNoCompatibleBinding` are true. |
| `reactive-route` | `framework` is `quarkus` or `micronaut`. `sameRouteAndProfile` and `blockingOperationReached` are true, `effectiveDispatch` is `event-loop`, and `offloadedBeforeOperation` is false. |
| `collect-latest-effect` | `replacementCancelledPreviousItem`, `effectRequiredByDeliveryContract` and `effectLeftPartlyCompleted` are true. `compensatedOrResumed` is false. |
| `supervised-deferred` | `sameSupervisedDeferred`, `computationFailed`, `joinedWithoutObservingResult` and `requiredResultReportedAsSuccess` are true. |
| `singleflight-waiter` | `sameInflightGroupAndKey`, `sharedWorkUsesFirstWaiterContext`, `firstWaiterCancellationAbortsSharedWork` and `laterWaiterStillEligible` are true. |
| `broadcast-lag` | `sameReceiverAndChannel`, `lagOccurredWhileChannelOpen`, `resumeRequiredByPolicy` and `lagCausedPermanentExit` are true. |

### Payload and packaging contract facts

Payload observations use `"kind": "payload"`. Tie the outcome to the same
supported payload, release, consumer, or resource on both sides. Keep decoder
errors and packaging warnings with the producer that emitted them.

| Contract | Required evidence for a finding |
| --- | --- |
| `shaded-provider` | `packagedClasspathValid`, `baselineConsumerResolvesRequiredProvider`, `sameConsumerExpectedAfterShading` and `packagedDescriptorLosesProvider` are true. `requiredProviderResolvesAfterShading` is false. |
| `kotlin-subtype` | `legacyDecoderInSupportedRelease`, `effectivePolymorphicSettingsResolved`, `newDiscriminatorReachesLegacyDecoder` and `legacyDecoderRejectsSupportedPayload` are true. |
| `kotlin-coercion` | `effectiveCoercionEnabled`, `exactInputMustBeRejected`, `invalidValueCoercedToDomainDefault` and `boundaryAcceptsCoercedDefault` are true. |
| `serde-untagged` | `sameSupportedPayload` and `variantChangeAltersRequiredInterpretation` are true. The string values `oldVariant` and `newVariant` differ. |
| `merge-patch-clear` | `sameResourceAndField`, `operationRequiresClearingExistingField`, `serdeOmitsNullField` and `mergePatchPreservesPriorField` are true. |

### Go service contract facts

Go service observations use `"kind": "go-service"`. Resolve the effective
client, operation, and owning application policy for both sides. Preserve
protocol errors and SDK results in the independent tool output.

| Contract | Required evidence for a finding |
| --- | --- |
| `redis-watch` | `sameWatchedKey`, `retriedConflictedAttempt`, `retryReusesExternalValue` and `committedWriteLosesConcurrentUpdate` are true. |
| `controller-finalizer` | `sameDeletionAndFinalizer`, `requiredCleanupFailed` and `finalizerRemovalPersisted` are true. `cleanupRecoveredBeforeRemoval` is false. |
| `controller-cache-index` | `sameResourceAndSelector`, `registeredLocalIndexExists`, `effectiveClientBypassesIndex` and `apiRejectsFieldSelector` are true. |
| `fiber-lifetime` | `sameRequestBackedData`, `consumerRunsAfterRequestReturns` and `retainedDataChangesOnReuse` are true. `effectiveConfigurationCopiesData` is false. |
| `sqs-batch` | `sameBatchEntry`, `topLevelErrorIsNil`, `resultReportsFailedEntry` and `failedEntryLosesRetryEligibility` are true. |
| `s3-multipart` | `sameUploadInBucket`, `partialUploadFailedWithStoredParts` and `effectiveUploaderLeavesPartsOnError` are true. `bucketAbortsWithinCleanupWindow` and `ownerAbortsWithinCleanupWindow` are false. |
| `metric-cardinality` | `sameInstrumentAndWorkload` and `newAttributeParticipatesInSeriesIdentity` are true. `observedDistinctSeries` exceeds `seriesBudget`. |

### JVM runtime contract facts

JVM runtime observations use `"kind": "jvm-runtime"`. Compare the same query
and driver profile or follow the endpoint captured by the actual Spring
context across test classes.

| Contract | Required evidence for a finding |
| --- | --- |
| `pgjdbc-cursor` | `sameQueryAndDriverProfile`, `cursorRequiredByReadContract` and `effectiveCursorSettingsIncompatible` are true. `configuredFetchSize` is positive and `observedInitialBufferedRows` exceeds `maxInitialBufferedRows`. |
| `stopped-testcontainer` | `sameCachedContextUsedByLaterTest`, `earlierJunitManagedContainerStopped`, `cachedEndpointBelongsToStoppedContainer`, `requiredConnectionToCachedEndpointFails` and `currentContainerEndpointWorks` are true. |

### Rust runtime contract facts

Rust runtime observations use `"kind": "rust-runtime"`. Bind the observation
to the effective input format, measurement profile, cache configuration, or
native registration contract.

| Contract | Required evidence for a finding |
| --- | --- |
| `mapped-range` | `sameMappingAndFormat`, `malformedHeaderReachesInputConsumer` and `consumedRangeViolatesHeaderBounds` are true. `exactFormatRangeValidatedBeforeUse` is false. |
| `criterion-boundary` | `sameBenchmarkAndOperation`, `operationExcludesSetupOrTeardown`, `effectiveMeasurementBoundaryResolved` and `excludedWorkMeasuredPerIteration` are true. |
| `moka-weight` | `sameCacheAndWorkload` and `effectiveCapacityCountsEntries` are true. `observedRetainedWeight` exceeds `retainedWeightBudget`. |
| `ffi-callback-drain` | `sameRegistrationAndContext`, `nativeContractAllowsInflightCallbackDuringUnregister`, `unregisterHasStarted`, `contextReleasedBeforeCallbackFinishes` and `callbackHasNoCompatibleRetainedContext` are true. |

### Rust transport contract facts

Rust transport observations use `"kind": "rust-transport"`. Use the same
logical redirect, listener or target and deployment profile on both sides.
Keep verifier errors and dependency resolution with the independent producer.

| Contract | Required evidence for a finding |
| --- | --- |
| `reqwest-redirect` | `sameClientAndRedirect`, `effectiveForwardingPolicyResolved`, `headerProtectedByOriginContract`, `destinationOutsidePermittedOrigin` and `headerReceivedByDestination` are true. |
| `rustls-chain` | `sameDeployedListenerAndExpectedTrust`, `baselineServedRequiredChain`, `configuredChainContainsRequiredIntermediate` and `handshakeFailsForMissingIntermediate` are true. `runtimePresentsIntermediate` is false. |
| `cargo-feature-contract` | `sameDeployedTargetProfileAndAdapter`, `cargoResolvedFeaturesCompared`, `effectiveFeatureChangeControlsAdapter`, `baselineEnforcedDeclaredTrustOrTimeout` and `observedAdapterBreaksDeclaredContract` are true. |

### Kotlin UI and injection contract facts

Kotlin UI and injection observations use `"kind": "kotlin-ui"`. Tie the
interaction, navigation or scope replacement to the same resolved application
profile on both sides. Compare bytes in the registry format specified by
the application.

| Contract | Required evidence for a finding |
| --- | --- |
| `compose-callback` | `sameEffectAndParent`, `effectKeysDeliberatelyUnchanged`, `parentRecomposedWithReplacementCallback` and `effectInvokesOldCallback` are true. |
| `compose-item-state` | `sameListAndInteraction`, `reorderedItemsUsePositionalIdentity`, `interactionStatePersistsAcrossReorder` and `stateObservedOnDifferentItem` are true. |
| `compose-saved-state` | `sameScreenAndNavigationProfile` and `effectiveRegistryIncludesRememberSaveablePayload` are true. `observedSavedStateBytes` exceeds `savedStateBudgetBytes`. |
| `koin-scope-capture` | `sameSingletonAndResolvedScope`, `effectiveOwnerLifetimeExceedsScope`, `shorterLivedInstanceReplacedOrClosed` and `singletonStillReachesOldInstance` are true. |

### JVM deployment contract facts

JVM deployment observations use `"kind": "jvm-deployment"`. Use the same
native release target or supported filesystem profile and its applicable
fault model on both sides. Format diagnostics and syscall observations stay
with the independent tool.

| Contract | Required evidence for a finding |
| --- | --- |
| `native-resource` | `sameNativeReleaseTargetAndHandler`, `nativeArtifactBuildsForTarget`, `baselineHandlerReadsRequiredResource`, `equivalentRuntimeResourceLookupResolved` and `headHandlerFailsToReadRequiredResource` are true. |
| `durable-replacement` | `sameOperationAndSupportedFilesystemProfile`, `replacementContractRequiresDurability`, `replacementReturnsSuccess`, `requiredPersistenceBarrierMissing` and `faultRecoveryLosesReplacement` are true. |

### Kotlin Native contract facts

Kotlin Native observations use `"kind": "kotlin-native"`. Compare the same
Swift-facing wrapper and native target while following the actual returned
job across the cancellation boundary.

| Contract | Required evidence for a finding |
| --- | --- |
| `swift-cancellation` | `sameSwiftWrapperAndReturnedNativeJob`, `cancellationRequiredByBridgeContract`, `callerCancellationObservedByWrapper` and `nativeJobRemainsActiveAfterWrapperReturns` are true. |

### Android lifecycle contract facts

Android lifecycle observations use `"kind": "android-lifecycle"`. Tie the
observation to the same work record and callback, the same observed
database and table, or the same retained component and recreated activity.

| Contract | Required evidence for a finding |
| --- | --- |
| `workmanager-completion` | `sameWorkAndRequiredResult`, `workmanagerReportsSuccess`, `requiredCallbackPendingAtSuccess` and `requiredCallbackFailedAfterSuccess` are true. `verifiedDurableHandoffBeforeSuccess` is false. |
| `room-invalidation` | `sameDatabaseFileAndObservedTable`, `writeFromSeparateLiveDatabaseInstance`, `requiredObservationDependsOnExternalWrite` and `verifiedObservationMissingUnderDeclaredWindow` are true. `effectivePathInvalidatesObserverAfterExternalWrite` is false. |
| `hilt-retained-activity` | `sameRetainedComponentAndWrapper`, `effectiveWrapperScopeOutlivesActivity`, `originalActivityDestroyedAfterRecreation` and `wrapperStillReachesDestroyedActivity` are true. |

### Operation contract facts

Use `"kind": "operation"` for the revision-bound effects in the
[follow-up ledger](ecosystem-rule-follow-up.md). Anchor each observation on the
operation that changed. Include the controlling transaction, migration,
handler, or dispatch site as a related location.

| Contract | Required evidence for a finding |
| --- | --- |
| `spring-rollback-retry` | `sameTransactionAsFailedAttempt`, `transactionRollbackOnlyAtRetry`, `retriedWriteRequiredToCommit` and `outerCompletionRollsBackRetriedWrite` are true. Resolve bound transaction identity, including propagation across intervening calls. |
| `room-migration-invariant` | `migrationPathSupported`, `schemaValidationPassed` and `sameLegacyDataAndRequiredInvariant` are true. `migratedDataSatisfiesRequiredInvariant` is false. Use a database from the supported legacy version and verify current-reader values after Room opens it. |
| `informer-tombstone` | `sameDeletedObjectAndDependentState`, `effectiveHandlerReceivesTombstone`, `handlerRejectsTombstoneBeforeCleanup` and `requiredDependentStateRemains` are true. Match the tombstone's key to the dependent state subject to the cleanup contract. |
| `tower-readiness-identity` | `sameRequestAndReadinessContract`, `requestDispatchedAcrossResolvedBoundary`, `pollReadyAndCallUseDistinctInstances` and `requestFailsForMissingReadiness` are true. `calledInstanceAcquiredReadiness` is false. This comparison requires a resolved dispatch boundary. The native `rust-tower-calls-clone-after-ready-on-original` rule covers the immediate typed clone. |

### Concurrency boundary facts

Use `"kind": "concurrency-boundary"`. Resolve the same workload, resource,
buffer, or scheduler on both revisions. Attach the effective settings or
ownership boundaries as related locations.

| Contract | Required evidence for a finding |
| --- | --- |
| `reactor-group-starvation` | `sameRequiredInputAndGrouping` and `groupBackpressurePreventsRequiredCompletion` are true. `effectiveActiveGroupLimit` is below `distinctGroupsInRequiredInput`. The probe must establish group backpressure as the completion failure. |
| `undelivered-channel-resource` | `sameCleanupRequiredResource`, `channelAcceptedOwnership`, `cancelledBeforeReceiverClaimedResource` and `resourceStillOpenAfterDeliveryTerminates` are true. Verify any undelivered callback and other effective cleanup before concluding the resource remains open. |
| `pool-buffer-escape` | `callerRequiresStableBytes`, `callerRetainsSliceAfterPut`, `sameBackingBufferReissued` and `laterCheckoutChangesRetainedBytes` are true. Match the later checkout to the same backing allocation. |
| `interval-catch-up` | `sameJobAndDelayProfile` is true. `observedImmediateCatchUpTicks` exceeds `catchUpTickLimit` under the effective missed-tick behavior. Observe ticks available immediately after the delay. |

### Completion boundary facts

Use `"kind": "completion-boundary"`. Attach the test configuration,
subscription policy, wrapper, or worker-admission logic that controls the
declared outcome.

| Contract | Required evidence for a finding |
| --- | --- |
| `spring-transactional-test` | `samePassingTestAndEffect`, `testRequiresCommitTimeEffect`, `effectiveTestTransactionRollsBack` and `commitControlObservesRequiredEffect` are true. `requiredCommitEffectWasExercised` is false. Verify the effective transaction behavior and a committing control for the same requirement. |
| `stale-state-replay` | `sameStateStreamAndDecision`, `decisionRequiresCurrentState`, `resubscriptionReplaysSupersededValue` and `decisionActsOnReplayBeforeRefresh` are true. Match the generation used by the decision to the actual resubscription. |
| `http-flush-capability` | `sameStreamingRouteAndClientContract`, `effectiveWrapperHidesFlushCapability`, `firstEventMissesRequiredDeliveryWindow` and `preservingFlushMeetsSameWindow` are true. Reproduce both paths with the same server, client, first event and delivery window. |
| `channel-worker-bound` | `sameWorkerWorkload`, `channelRetainsEffectiveCapacity` and `consumerSpawnsOverlappingWorkAfterReceive` are true. `observedPeakActiveWorkers` exceeds `activeWorkerLimit`. Measure running work independently of the queue size. |

### Client boundary facts

Use `"kind": "client-boundary"`. Match each deployed reader, restored action,
retried operation or connection workload to the relevant versions and profile.

| Contract | Required evidence for a finding |
| --- | --- |
| `avro-reader-interpretation` | `sameSupportedPayloadAndDeployedReader`, `configuredSchemaCompatibilityPasses`, `interpretationRequiredByConsumer` and `deployedReaderObservesChangedMeaning` are true. Record the configured compatibility result and replay the same logical value against the deployed reader. |
| `restored-compose-action` | `sameRestoredUiAndActionIdentity`, `originalActionCompletedBeforeSave`, `actionRequiresSingleExecution` and `restoredStateCausesSecondExecution` are true. Verify that recreation restores the same durable UI state and the same action identity. |
| `grpc-repeated-effect` | `sameRpcOperationAcrossAttempts`, `effectRequiresSingleExecution`, `firstEffectCommitsBeforeResponseFailure` and `retryCommitsSameEffectAgain` are true. Match server outcomes for attempts of the same logical operation. |
| `reqwest-connection-budget` | `sameTargetTransportAndRequestWorkload` and `clientLifetimeChangeCausesExtraConnections` are true. `observedOpenedConnections` exceeds `connectionBudget`. This performance comparison requires the same protocol, target, proxy and request workload. |

### Deployment boundary facts

Use `"kind": "deployment-boundary"`. Resolve the downstream resource, HTTP
route, or exporter and its required budget in the active deployment profile.

| Contract | Required evidence for a finding |
| --- | --- |
| `virtual-thread-fan-out` | `sameWorkloadAndDownstreamPool` and `virtualThreadFanOutCausesExtraOutstandingRequests` are true. `observedPeakOutstandingRequests` exceeds `downstreamOutstandingRequestBudget`. Measure downstream active and waiting requests at the same admission boundary. |
| `decoded-route-budget` | `wireGuardReachesSameResolvedRoute`, `decoderRunsAcrossMiddlewareBoundary` and `routeAcceptsMeasuredDecodedPayload` are true. `wireBytes` is at or below `wireByteLimit`, and `decodedBytes` exceeds `decodedByteBudget`. The existing Go source rule covers direct supported copies. This evidence comparison follows the effective guard into the separate decoder consumer. |
| `telemetry-export-drain` | `sameExporterAndAcceptedRecordBatch`, `shutdownContractRequiresExport` and `applicationReportsShutdownComplete` are true. `verifiedExportedRecordsAtReport` is below `requiredExportCount` at that lifecycle boundary. |
