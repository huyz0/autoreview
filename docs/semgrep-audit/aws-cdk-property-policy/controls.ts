import { aws_s3 as storage, aws_codebuild as build } from "aws-cdk-lib";
import { Bucket as Store, BucketEncryption } from "aws-cdk-lib/aws-s3";

new storage.Bucket(scope, "Missing", { versioned: true }); // finding: bucket
new Store(scope, "Unencrypted", { encryption: BucketEncryption.UNENCRYPTED }); // finding: bucket
new Store(scope, "Managed", { encryption: BucketEncryption.S3_MANAGED });
new Store(scope, "Key", { encryptionKey: key });
new Store(scope, "Unknown", options);
new Store(scope, "Mixed", { ...options });
new build.PipelineProject(scope, "Badge", { badge: true }); // finding: badge
new build.Project(scope, "Disabled", { badge: false });
new build.Project(scope, "Default", {});
new build.Project(scope, "Unknown", options);

function local(Store: LocalBucket, build: LocalBuild) {
    new Store(scope, "Unrelated");
    new build.Project(scope, "Unrelated", { badge: true });
}
