use super::{Qualification, json};

pub(super) fn cases() -> impl Iterator<Item = Qualification> {
    operation_cases()
        .into_iter()
        .chain(concurrency_boundary_cases())
        .chain(completion_boundary_cases())
        .chain(client_boundary_cases())
        .chain(deployment_boundary_cases())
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
