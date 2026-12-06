use super::*;
use serde_json::{Value, json};

fn observation(id: &str, fact: Value) -> Value {
    json!({
        "site": {"id": id, "at": {"path": format!("src/{id}"), "line": 2},
            "related": [{"path": "framework.lock", "line": 4}]},
        "frameworkVersion": "1.2.3", "fact": fact,
    })
}

type Qualification = (Value, &'static str, Value);

fn cases() -> impl Iterator<Item = Qualification> {
    initial_cases()
        .into_iter()
        .chain(database_cases())
        .chain(messaging_cases())
}

fn initial_cases() -> [Qualification; 5] {
    [
        (
            json!({"kind":"spring-post-commit", "synchronous":true,"afterCommit":true,"writeUsesCompletedTransaction":true}),
            "writeUsesCompletedTransaction",
            json!(false),
        ),
        (
            json!({"kind":"jpa-bulk-update", "bulkTargetsLoadedRowAndReadField":true,"sameManagedEntityReadAfterUpdate":true,"entityRefreshedBeforeRead":false}),
            "entityRefreshedBeforeRead",
            json!(true),
        ),
        (
            json!({"kind":"ktor-receive", "sameServerCall":true,"firstReceiveConsumesBody":true,"secondReceiveReadsBody":true,"effectiveBodyCacheSupportsRepeat":false}),
            "effectiveBodyCacheSupportsRepeat",
            json!(true),
        ),
        (
            json!({"kind":"axum-route-layer", "sameRouter":true,"requiresLayer":true,"layerOrder":1,"routeOrder":2,"equivalentProtectionApplied":false}),
            "routeOrder",
            json!(0),
        ),
        (
            json!({"kind":"tokio-resource-timeout", "timeoutOwnsJoinHandle":true,"cleanupOnTimeout":true,"workerCanUseSameResource":true,"workerStoppedBeforeCleanup":false}),
            "workerStoppedBeforeCleanup",
            json!(true),
        ),
    ]
}

fn database_cases() -> [Qualification; 7] {
    [
        (
            json!({"kind":"database","contract":"hibernate-read-only","sameManagedEntity":true,"simpleMappedProperty":true,"effectivelyReadOnlyAtMutation":true,"requiredWriteReliesOnDirtyCheck":true}),
            "effectivelyReadOnlyAtMutation",
            json!(false),
        ),
        (
            json!({"kind":"database","contract":"r2dbc-connection","transactionActiveInPublisher":true,"rawConnectionIsSeparate":true,"requiredWriteUsesRawConnection":true}),
            "rawConnectionIsSeparate",
            json!(false),
        ),
        (
            json!({"kind":"database","contract":"jooq-outer-context","callbackTransactionActive":true,"outerAndScopedConnectionsDiffer":true,"requiredWriteUsesOuterContext":true}),
            "requiredWriteUsesOuterContext",
            json!(false),
        ),
        (
            json!({"kind":"database","contract":"exposed-query","sameLazyQuery":true,"evaluatedAfterOriginalTransactionEnds":true,"compatibleTransactionActiveAtEvaluation":false}),
            "evaluatedAfterOriginalTransactionEnds",
            json!(false),
        ),
        (
            json!({"kind":"database","contract":"go-transaction-pool","samePool":true,"maxConnections":1,"transactionHoldsLeaseUntilFollowupFinishes":true,"readQueryRequiresAnotherLease":true}),
            "readQueryRequiresAnotherLease",
            json!(false),
        ),
        (
            json!({"kind":"database","contract":"sqlx-stream-pool","samePool":true,"maxConnections":1,"streamHoldsLeaseUntilFollowupFinishes":true,"followupRequiresAnotherLease":true}),
            "streamHoldsLeaseUntilFollowupFinishes",
            json!(false),
        ),
        (
            json!({"kind":"database","contract":"diesel-optimistic-write","optimisticWriteRequired":true,"updateReturnsNoMatchingRow":true,"optionalMapsNoRowToNone":true,"noneIsReportedAsSuccess":true}),
            "noneIsReportedAsSuccess",
            json!(false),
        ),
    ]
}

fn messaging_cases() -> [Qualification; 5] {
    [
        (
            json!({"kind":"messaging","contract":"kafka-retry-rewind","sameConsumerPartition":true,"monotonicCommitRequired":true,"failedEarlierOffsetRetried":true,"lastCommittedOffsetBeforeRetry":2,"acceptedRetryOffset":1}),
            "acceptedRetryOffset",
            json!(2),
        ),
        (
            json!({"kind":"messaging","contract":"kafka-poll-lease","sameConsumerProfile":true,"measuredBatchWorkMs":1800,"effectivePollLeaseMs":1000,"pollLeaseCausedAssignmentLoss":true}),
            "effectivePollLeaseMs",
            json!(10000),
        ),
        (
            json!({"kind":"messaging","contract":"kafka-commit-frontier","client":"go-franz","sameConsumerPartition":true,"completionContractApplies":true,"unfinishedRecordSkipped":true,"contiguousCompletedNextOffset":0,"acceptedCommittedNextOffset":2}),
            "acceptedCommittedNextOffset",
            json!(0),
        ),
        (
            json!({"kind":"messaging","contract":"kafka-commit-frontier","client":"rust-rdkafka","sameConsumerPartition":true,"completionContractApplies":true,"unfinishedRecordSkipped":true,"contiguousCompletedNextOffset":0,"acceptedCommittedNextOffset":2}),
            "acceptedCommittedNextOffset",
            json!(0),
        ),
        (
            json!({"kind":"messaging","contract":"jetstream-ack","sameDeliveryAndEffect":true,"effectRequiredBeforeAck":true,"ackConfirmed":true,"effectCommittedBeforeAck":false,"durableHandoffBeforeAck":false}),
            "effectCommittedBeforeAck",
            json!(true),
        ),
    ]
}

fn transport_cases() -> [(Value, &'static str, Value); 8] {
    [
        (
            json!({"kind":"transport","contract":"jaxrs-committed-status","sameResponse":true,"streamCommittedBeforeFailure":true,"replacementStatusRequiredAndAttempted":true,"replacementStatusReachedClient":false}),
            "streamCommittedBeforeFailure",
            json!(false),
        ),
        (
            json!({"kind":"transport","contract":"java-grpc-backpressure","sameObserver":true,"sendsWhileTransportUnready":true,"pendingMessageBudget":2,"observedPendingMessages":8}),
            "observedPendingMessages",
            json!(0),
        ),
        (
            json!({"kind":"transport","contract":"ktor-validation","sameClientRequestPolicy":true,"rejectedStatus":400,"wrapperExpectedToMapStatus":true,"statusOutcome":"throws-before-mapping"}),
            "statusOutcome",
            json!("mapped-by-wrapper"),
        ),
        (
            json!({"kind":"transport","contract":"ktor-engine-deadline","sameRequestOperation":true,"effectiveEngineAndPluginsResolved":true,"operationDeadlineMs":200,"observedElapsedMs":750,"operationEnforcedDeadline":false}),
            "operationEnforcedDeadline",
            json!(true),
        ),
        (
            json!({"kind":"transport","contract":"go-upgraded-connections","sameServerAndTrackedConnections":true,"shutdownReturnedBeforeCleanup":true,"connectionsUpgradedPastServerOwnership":true,"upgradedConnectionUsedResourceAfterCleanup":true}),
            "upgradedConnectionUsedResourceAfterCleanup",
            json!(false),
        ),
        (
            json!({"kind":"transport","contract":"go-http-retry-body","sameRequestAndBody":true,"firstAttemptConsumedBody":true,"replayRequiredOriginalPayload":true,"retryRebuiltOrRewoundBody":false}),
            "retryRebuiltOrRewoundBody",
            json!(true),
        ),
        (
            json!({"kind":"transport","contract":"tower-retry-deadline","sameServiceConfiguration":true,"retryRestartsInnerTimer":true,"totalDeadlineMs":70,"observedElapsedMs":82}),
            "observedElapsedMs",
            json!(61),
        ),
        (
            json!({"kind":"transport","contract":"tonic-remote-deadline","sameOutgoingRpc":true,"localEndpointTimeoutConfigured":true,"remoteDeadlineRequired":true,"emittedRemoteDeadline":false}),
            "emittedRemoteDeadline",
            json!(true),
        ),
    ]
}

fn dispatch_cases() -> [Qualification; 7] {
    [
        (
            json!({"kind":"dispatch","contract":"scoped-value-handoff","sameScopedKey":true,"callerBindingActive":true,"executorHandoff":true,"workerReadHasNoCompatibleBinding":true}),
            "workerReadHasNoCompatibleBinding",
            json!(false),
        ),
        (
            json!({"kind":"dispatch","contract":"reactive-route","framework":"quarkus","sameRouteAndProfile":true,"effectiveDispatch":"event-loop","blockingOperationReached":true,"offloadedBeforeOperation":false}),
            "effectiveDispatch",
            json!("worker"),
        ),
        (
            json!({"kind":"dispatch","contract":"reactive-route","framework":"micronaut","sameRouteAndProfile":true,"effectiveDispatch":"event-loop","blockingOperationReached":true,"offloadedBeforeOperation":false}),
            "effectiveDispatch",
            json!("worker"),
        ),
        (
            json!({"kind":"dispatch","contract":"collect-latest-effect","replacementCancelledPreviousItem":true,"effectRequiredByDeliveryContract":true,"effectLeftPartlyCompleted":true,"compensatedOrResumed":false}),
            "effectLeftPartlyCompleted",
            json!(false),
        ),
        (
            json!({"kind":"dispatch","contract":"supervised-deferred","sameSupervisedDeferred":true,"computationFailed":true,"joinedWithoutObservingResult":true,"requiredResultReportedAsSuccess":true}),
            "requiredResultReportedAsSuccess",
            json!(false),
        ),
        (
            json!({"kind":"dispatch","contract":"singleflight-waiter","sameInflightGroupAndKey":true,"sharedWorkUsesFirstWaiterContext":true,"firstWaiterCancellationAbortsSharedWork":true,"laterWaiterStillEligible":true}),
            "sharedWorkUsesFirstWaiterContext",
            json!(false),
        ),
        (
            json!({"kind":"dispatch","contract":"broadcast-lag","sameReceiverAndChannel":true,"lagOccurredWhileChannelOpen":true,"resumeRequiredByPolicy":true,"lagCausedPermanentExit":true}),
            "lagCausedPermanentExit",
            json!(false),
        ),
    ]
}

fn payload_cases() -> [Qualification; 5] {
    [
        (
            json!({"kind":"payload","contract":"shaded-provider","packagedClasspathValid":true,"baselineConsumerResolvesRequiredProvider":true,"sameConsumerExpectedAfterShading":true,"packagedDescriptorLosesProvider":true,"requiredProviderResolvesAfterShading":false}),
            "requiredProviderResolvesAfterShading",
            json!(true),
        ),
        (
            json!({"kind":"payload","contract":"kotlin-subtype","legacyDecoderInSupportedRelease":true,"effectivePolymorphicSettingsResolved":true,"newDiscriminatorReachesLegacyDecoder":true,"legacyDecoderRejectsSupportedPayload":true}),
            "legacyDecoderRejectsSupportedPayload",
            json!(false),
        ),
        (
            json!({"kind":"payload","contract":"kotlin-coercion","effectiveCoercionEnabled":true,"exactInputMustBeRejected":true,"invalidValueCoercedToDomainDefault":true,"boundaryAcceptsCoercedDefault":true}),
            "effectiveCoercionEnabled",
            json!(false),
        ),
        (
            json!({"kind":"payload","contract":"serde-untagged","sameSupportedPayload":true,"oldVariant":"Detailed","newVariant":"General","variantChangeAltersRequiredInterpretation":true}),
            "newVariant",
            json!("Detailed"),
        ),
        (
            json!({"kind":"payload","contract":"merge-patch-clear","sameResourceAndField":true,"operationRequiresClearingExistingField":true,"serdeOmitsNullField":true,"mergePatchPreservesPriorField":true}),
            "serdeOmitsNullField",
            json!(false),
        ),
    ]
}

fn go_service_cases() -> [Qualification; 7] {
    [
        (
            json!({"kind":"go-service","contract":"redis-watch","sameWatchedKey":true,"retriedConflictedAttempt":true,"retryReusesExternalValue":true,"committedWriteLosesConcurrentUpdate":true}),
            "retryReusesExternalValue",
            json!(false),
        ),
        (
            json!({"kind":"go-service","contract":"controller-finalizer","sameDeletionAndFinalizer":true,"requiredCleanupFailed":true,"finalizerRemovalPersisted":true,"cleanupRecoveredBeforeRemoval":false}),
            "finalizerRemovalPersisted",
            json!(false),
        ),
        (
            json!({"kind":"go-service","contract":"controller-cache-index","sameResourceAndSelector":true,"registeredLocalIndexExists":true,"effectiveClientBypassesIndex":true,"apiRejectsFieldSelector":true}),
            "effectiveClientBypassesIndex",
            json!(false),
        ),
        (
            json!({"kind":"go-service","contract":"fiber-lifetime","sameRequestBackedData":true,"effectiveConfigurationCopiesData":false,"consumerRunsAfterRequestReturns":true,"retainedDataChangesOnReuse":true}),
            "effectiveConfigurationCopiesData",
            json!(true),
        ),
        (
            json!({"kind":"go-service","contract":"sqs-batch","sameBatchEntry":true,"topLevelErrorIsNil":true,"resultReportsFailedEntry":true,"failedEntryLosesRetryEligibility":true}),
            "failedEntryLosesRetryEligibility",
            json!(false),
        ),
        (
            json!({"kind":"go-service","contract":"s3-multipart","sameUploadInBucket":true,"partialUploadFailedWithStoredParts":true,"effectiveUploaderLeavesPartsOnError":true,"bucketAbortsWithinCleanupWindow":false,"ownerAbortsWithinCleanupWindow":false}),
            "effectiveUploaderLeavesPartsOnError",
            json!(false),
        ),
        (
            json!({"kind":"go-service","contract":"metric-cardinality","sameInstrumentAndWorkload":true,"newAttributeParticipatesInSeriesIdentity":true,"observedDistinctSeries":8,"seriesBudget":2}),
            "observedDistinctSeries",
            json!(2),
        ),
    ]
}

fn jvm_runtime_cases() -> [Qualification; 2] {
    [
        (
            json!({"kind":"jvm-runtime","contract":"pgjdbc-cursor","sameQueryAndDriverProfile":true,"cursorRequiredByReadContract":true,"effectiveCursorSettingsIncompatible":true,"configuredFetchSize":25,"maxInitialBufferedRows":25,"observedInitialBufferedRows":1000}),
            "observedInitialBufferedRows",
            json!(25),
        ),
        (
            json!({"kind":"jvm-runtime","contract":"stopped-testcontainer","sameCachedContextUsedByLaterTest":true,"earlierJunitManagedContainerStopped":true,"cachedEndpointBelongsToStoppedContainer":true,"requiredConnectionToCachedEndpointFails":true,"currentContainerEndpointWorks":true}),
            "cachedEndpointBelongsToStoppedContainer",
            json!(false),
        ),
    ]
}

fn rust_runtime_cases() -> [Qualification; 4] {
    [
        (
            json!({"kind":"rust-runtime","contract":"mapped-range","sameMappingAndFormat":true,"malformedHeaderReachesInputConsumer":true,"consumedRangeViolatesHeaderBounds":true,"exactFormatRangeValidatedBeforeUse":false}),
            "exactFormatRangeValidatedBeforeUse",
            json!(true),
        ),
        (
            json!({"kind":"rust-runtime","contract":"criterion-boundary","sameBenchmarkAndOperation":true,"operationExcludesSetupOrTeardown":true,"effectiveMeasurementBoundaryResolved":true,"excludedWorkMeasuredPerIteration":true}),
            "excludedWorkMeasuredPerIteration",
            json!(false),
        ),
        (
            json!({"kind":"rust-runtime","contract":"moka-weight","sameCacheAndWorkload":true,"retainedWeightBudget":8,"observedRetainedWeight":12,"effectiveCapacityCountsEntries":true}),
            "observedRetainedWeight",
            json!(8),
        ),
        (
            json!({"kind":"rust-runtime","contract":"ffi-callback-drain","sameRegistrationAndContext":true,"nativeContractAllowsInflightCallbackDuringUnregister":true,"unregisterHasStarted":true,"contextReleasedBeforeCallbackFinishes":true,"callbackHasNoCompatibleRetainedContext":true}),
            "contextReleasedBeforeCallbackFinishes",
            json!(false),
        ),
    ]
}

fn rust_transport_cases() -> [Qualification; 3] {
    [
        (
            json!({"kind":"rust-transport","contract":"reqwest-redirect","sameClientAndRedirect":true,"effectiveForwardingPolicyResolved":true,"headerProtectedByOriginContract":true,"destinationOutsidePermittedOrigin":true,"headerReceivedByDestination":true}),
            "headerReceivedByDestination",
            json!(false),
        ),
        (
            json!({"kind":"rust-transport","contract":"rustls-chain","sameDeployedListenerAndExpectedTrust":true,"baselineServedRequiredChain":true,"configuredChainContainsRequiredIntermediate":true,"runtimePresentsIntermediate":false,"handshakeFailsForMissingIntermediate":true}),
            "runtimePresentsIntermediate",
            json!(true),
        ),
        (
            json!({"kind":"rust-transport","contract":"cargo-feature-contract","sameDeployedTargetProfileAndAdapter":true,"cargoResolvedFeaturesCompared":true,"effectiveFeatureChangeControlsAdapter":true,"baselineEnforcedDeclaredTrustOrTimeout":true,"observedAdapterBreaksDeclaredContract":true}),
            "observedAdapterBreaksDeclaredContract",
            json!(false),
        ),
    ]
}

fn kotlin_ui_cases() -> [Qualification; 4] {
    [
        (
            json!({"kind":"kotlin-ui","contract":"compose-callback","sameEffectAndParent":true,"effectKeysDeliberatelyUnchanged":true,"parentRecomposedWithReplacementCallback":true,"effectInvokesOldCallback":true}),
            "effectInvokesOldCallback",
            json!(false),
        ),
        (
            json!({"kind":"kotlin-ui","contract":"compose-item-state","sameListAndInteraction":true,"reorderedItemsUsePositionalIdentity":true,"interactionStatePersistsAcrossReorder":true,"stateObservedOnDifferentItem":true}),
            "stateObservedOnDifferentItem",
            json!(false),
        ),
        (
            json!({"kind":"kotlin-ui","contract":"compose-saved-state","sameScreenAndNavigationProfile":true,"effectiveRegistryIncludesRememberSaveablePayload":true,"savedStateBudgetBytes":512,"observedSavedStateBytes":8347}),
            "observedSavedStateBytes",
            json!(166),
        ),
        (
            json!({"kind":"kotlin-ui","contract":"koin-scope-capture","sameSingletonAndResolvedScope":true,"effectiveOwnerLifetimeExceedsScope":true,"shorterLivedInstanceReplacedOrClosed":true,"singletonStillReachesOldInstance":true}),
            "singletonStillReachesOldInstance",
            json!(false),
        ),
    ]
}

fn jvm_deployment_cases() -> [Qualification; 2] {
    [
        (
            json!({"kind":"jvm-deployment","contract":"native-resource","sameNativeReleaseTargetAndHandler":true,"nativeArtifactBuildsForTarget":true,"baselineHandlerReadsRequiredResource":true,"equivalentRuntimeResourceLookupResolved":true,"headHandlerFailsToReadRequiredResource":true}),
            "headHandlerFailsToReadRequiredResource",
            json!(false),
        ),
        (
            json!({"kind":"jvm-deployment","contract":"durable-replacement","sameOperationAndSupportedFilesystemProfile":true,"replacementContractRequiresDurability":true,"replacementReturnsSuccess":true,"requiredPersistenceBarrierMissing":true,"faultRecoveryLosesReplacement":true}),
            "faultRecoveryLosesReplacement",
            json!(false),
        ),
    ]
}

fn kotlin_native_case() -> [Qualification; 1] {
    [(
        json!({"kind":"kotlin-native","contract":"swift-cancellation","sameSwiftWrapperAndReturnedNativeJob":true,"cancellationRequiredByBridgeContract":true,"callerCancellationObservedByWrapper":true,"nativeJobRemainsActiveAfterWrapperReturns":true}),
        "nativeJobRemainsActiveAfterWrapperReturns",
        json!(false),
    )]
}

fn android_lifecycle_cases() -> [Qualification; 3] {
    [
        (
            json!({"kind":"android-lifecycle","contract":"workmanager-completion","sameWorkAndRequiredResult":true,"workmanagerReportsSuccess":true,"requiredCallbackPendingAtSuccess":true,"requiredCallbackFailedAfterSuccess":true,"verifiedDurableHandoffBeforeSuccess":false}),
            "requiredCallbackPendingAtSuccess",
            json!(false),
        ),
        (
            json!({"kind":"android-lifecycle","contract":"room-invalidation","sameDatabaseFileAndObservedTable":true,"writeFromSeparateLiveDatabaseInstance":true,"requiredObservationDependsOnExternalWrite":true,"effectivePathInvalidatesObserverAfterExternalWrite":false,"verifiedObservationMissingUnderDeclaredWindow":true}),
            "effectivePathInvalidatesObserverAfterExternalWrite",
            json!(true),
        ),
        (
            json!({"kind":"android-lifecycle","contract":"hilt-retained-activity","sameRetainedComponentAndWrapper":true,"effectiveWrapperScopeOutlivesActivity":true,"originalActivityDestroyedAfterRecreation":true,"wrapperStillReachesDestroyedActivity":true}),
            "wrapperStillReachesDestroyedActivity",
            json!(false),
        ),
    ]
}

fn operation_cases() -> [Qualification; 4] {
    [
        (
            json!({"kind":"operation","contract":"spring-rollback-retry","sameTransactionAsFailedAttempt":true,"transactionRollbackOnlyAtRetry":true,"retriedWriteRequiredToCommit":true,"outerCompletionRollsBackRetriedWrite":true}),
            "transactionRollbackOnlyAtRetry",
            json!(false),
        ),
        (
            json!({"kind":"operation","contract":"room-migration-invariant","migrationPathSupported":true,"schemaValidationPassed":true,"sameLegacyDataAndRequiredInvariant":true,"migratedDataSatisfiesRequiredInvariant":false}),
            "migratedDataSatisfiesRequiredInvariant",
            json!(true),
        ),
        (
            json!({"kind":"operation","contract":"informer-tombstone","sameDeletedObjectAndDependentState":true,"effectiveHandlerReceivesTombstone":true,"handlerRejectsTombstoneBeforeCleanup":true,"requiredDependentStateRemains":true}),
            "handlerRejectsTombstoneBeforeCleanup",
            json!(false),
        ),
        (
            json!({"kind":"operation","contract":"tower-readiness-identity","sameRequestAndReadinessContract":true,"requestDispatchedAcrossResolvedBoundary":true,"pollReadyAndCallUseDistinctInstances":true,"calledInstanceAcquiredReadiness":false,"requestFailsForMissingReadiness":true}),
            "pollReadyAndCallUseDistinctInstances",
            json!(false),
        ),
    ]
}

fn concurrency_boundary_cases() -> [Qualification; 4] {
    [
        (
            json!({"kind":"concurrency-boundary","contract":"reactor-group-starvation","sameRequiredInputAndGrouping":true,"effectiveActiveGroupLimit":1,"distinctGroupsInRequiredInput":4,"groupBackpressurePreventsRequiredCompletion":true}),
            "effectiveActiveGroupLimit",
            json!(4),
        ),
        (
            json!({"kind":"concurrency-boundary","contract":"undelivered-channel-resource","sameCleanupRequiredResource":true,"channelAcceptedOwnership":true,"cancelledBeforeReceiverClaimedResource":true,"resourceStillOpenAfterDeliveryTerminates":true}),
            "resourceStillOpenAfterDeliveryTerminates",
            json!(false),
        ),
        (
            json!({"kind":"concurrency-boundary","contract":"pool-buffer-escape","callerRequiresStableBytes":true,"callerRetainsSliceAfterPut":true,"sameBackingBufferReissued":true,"laterCheckoutChangesRetainedBytes":true}),
            "laterCheckoutChangesRetainedBytes",
            json!(false),
        ),
        (
            json!({"kind":"concurrency-boundary","contract":"interval-catch-up","sameJobAndDelayProfile":true,"catchUpTickLimit":1,"observedImmediateCatchUpTicks":5}),
            "observedImmediateCatchUpTicks",
            json!(1),
        ),
    ]
}

fn completion_boundary_cases() -> [Qualification; 4] {
    [
        (
            json!({"kind":"completion-boundary","contract":"spring-transactional-test","samePassingTestAndEffect":true,"testRequiresCommitTimeEffect":true,"effectiveTestTransactionRollsBack":true,"requiredCommitEffectWasExercised":false,"commitControlObservesRequiredEffect":true}),
            "requiredCommitEffectWasExercised",
            json!(true),
        ),
        (
            json!({"kind":"completion-boundary","contract":"stale-state-replay","sameStateStreamAndDecision":true,"decisionRequiresCurrentState":true,"resubscriptionReplaysSupersededValue":true,"decisionActsOnReplayBeforeRefresh":true}),
            "decisionActsOnReplayBeforeRefresh",
            json!(false),
        ),
        (
            json!({"kind":"completion-boundary","contract":"http-flush-capability","sameStreamingRouteAndClientContract":true,"effectiveWrapperHidesFlushCapability":true,"firstEventMissesRequiredDeliveryWindow":true,"preservingFlushMeetsSameWindow":true}),
            "firstEventMissesRequiredDeliveryWindow",
            json!(false),
        ),
        (
            json!({"kind":"completion-boundary","contract":"channel-worker-bound","sameWorkerWorkload":true,"channelRetainsEffectiveCapacity":true,"consumerSpawnsOverlappingWorkAfterReceive":true,"activeWorkerLimit":2,"observedPeakActiveWorkers":4}),
            "observedPeakActiveWorkers",
            json!(2),
        ),
    ]
}

fn client_boundary_cases() -> [Qualification; 4] {
    [
        (
            json!({"kind":"client-boundary","contract":"avro-reader-interpretation","sameSupportedPayloadAndDeployedReader":true,"configuredSchemaCompatibilityPasses":true,"interpretationRequiredByConsumer":true,"deployedReaderObservesChangedMeaning":true}),
            "deployedReaderObservesChangedMeaning",
            json!(false),
        ),
        (
            json!({"kind":"client-boundary","contract":"restored-compose-action","sameRestoredUiAndActionIdentity":true,"originalActionCompletedBeforeSave":true,"actionRequiresSingleExecution":true,"restoredStateCausesSecondExecution":true}),
            "restoredStateCausesSecondExecution",
            json!(false),
        ),
        (
            json!({"kind":"client-boundary","contract":"grpc-repeated-effect","sameRpcOperationAcrossAttempts":true,"effectRequiresSingleExecution":true,"firstEffectCommitsBeforeResponseFailure":true,"retryCommitsSameEffectAgain":true}),
            "retryCommitsSameEffectAgain",
            json!(false),
        ),
        (
            json!({"kind":"client-boundary","contract":"reqwest-connection-budget","sameTargetTransportAndRequestWorkload":true,"clientLifetimeChangeCausesExtraConnections":true,"connectionBudget":1,"observedOpenedConnections":4}),
            "observedOpenedConnections",
            json!(1),
        ),
    ]
}

fn deployment_boundary_cases() -> [Qualification; 3] {
    [
        (
            json!({"kind":"deployment-boundary","contract":"virtual-thread-fan-out","sameWorkloadAndDownstreamPool":true,"virtualThreadFanOutCausesExtraOutstandingRequests":true,"downstreamOutstandingRequestBudget":4,"observedPeakOutstandingRequests":8}),
            "observedPeakOutstandingRequests",
            json!(4),
        ),
        (
            json!({"kind":"deployment-boundary","contract":"decoded-route-budget","wireGuardReachesSameResolvedRoute":true,"decoderRunsAcrossMiddlewareBoundary":true,"routeAcceptsMeasuredDecodedPayload":true,"wireBytes":58,"wireByteLimit":1024,"decodedBytes":8203,"decodedByteBudget":4096}),
            "routeAcceptsMeasuredDecodedPayload",
            json!(false),
        ),
        (
            json!({"kind":"deployment-boundary","contract":"telemetry-export-drain","sameExporterAndAcceptedRecordBatch":true,"shutdownContractRequiresExport":true,"applicationReportsShutdownComplete":true,"verifiedExportedRecordsAtReport":0,"requiredExportCount":1}),
            "verifiedExportedRecordsAtReport",
            json!(1),
        ),
    ]
}

#[test]
fn each_rule_compares_a_regression_and_reports_an_unresolved_fact() {
    for (fact, control, pass) in cases()
        .chain(transport_cases())
        .chain(dispatch_cases())
        .chain(payload_cases())
        .chain(go_service_cases())
        .chain(jvm_runtime_cases())
        .chain(rust_runtime_cases())
        .chain(rust_transport_cases())
        .chain(kotlin_ui_cases())
        .chain(jvm_deployment_cases())
        .chain(kotlin_native_case())
        .chain(android_lifecycle_cases())
        .chain(operation_cases())
        .chain(concurrency_boundary_cases())
        .chain(completion_boundary_cases())
        .chain(client_boundary_cases())
        .chain(deployment_boundary_cases())
    {
        let mut before = fact.clone();
        before[control] = pass;
        let mut evidence = json!({"version":1,"base":"old","head":"new","producer":"ci-fixture", "scopes":[{
            "module":"demo","profile":"test","before":[observation("site", before.clone())], "after":[observation("site", fact.clone())]
        }]});
        let changed = BTreeSet::from(["framework.lock"]);
        let evaluate = |evidence: &Value| {
            serde_json::from_value::<Bundle>(evidence.clone())
                .unwrap()
                .evaluate(&changed)
                .unwrap()
        };
        let positive = evaluate(&evidence);
        assert_eq!(positive.findings.len(), 1, "{fact:?}");
        assert!(positive.gaps.is_empty());
        assert_eq!(positive.findings[0].location.path, "src/site");
        assert_eq!(
            positive.findings[0].related_locations.as_ref().unwrap()[0].path,
            "framework.lock"
        );
        evidence["scopes"][0]["after"][0]["fact"] = before;
        let passing = evaluate(&evidence);
        assert!(passing.findings.is_empty() && passing.gaps.is_empty());
        evidence["scopes"][0]["after"][0]["fact"] = fact;
        evidence["scopes"][0]["after"][0]["fact"][control] = Value::Null;
        let unresolved = evaluate(&evidence);
        assert!(unresolved.findings.is_empty());
        assert_eq!(unresolved.gaps.len(), 1);
    }
}

#[test]
fn rejects_stale_artifacts_and_ignores_unchanged_or_preexisting_contracts() {
    let (fact, control, pass) = cases().next().unwrap();
    let mut evidence = json!({"version":1,"base":"old","head":"new","producer":"ci-fixture", "scopes":[{
        "module":"demo","profile":"test","before":[observation("site", fact.clone())], "after":[observation("site", fact.clone())]
    }]});
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("contracts.json");
    std::fs::write(&path, evidence.to_string()).unwrap();
    let changed = BTreeSet::from(["framework.lock"]);
    assert!(compare(root.path(), "contracts.json", "old", "stale", &changed).is_err());
    assert!(
        compare(root.path(), "contracts.json", "old", "new", &changed)
            .unwrap()
            .findings
            .is_empty()
    );
    evidence["scopes"][0]["before"][0]["fact"][control] = pass;
    std::fs::write(&path, evidence.to_string()).unwrap();
    assert!(
        compare(
            root.path(),
            "contracts.json",
            "old",
            "new",
            &BTreeSet::from(["other"])
        )
        .unwrap()
        .findings
        .is_empty()
    );
}
