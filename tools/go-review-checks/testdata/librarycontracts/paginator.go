package librarycontracts

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/s3"
)

func losesPageError(ctx context.Context, paginator *s3.ListObjectsV2Paginator) (int, error) {
	count := 0
	for paginator.HasMorePages() {
		page, _ := paginator.NextPage(ctx) // want `NextPage error is discarded`
		count += len(page.Contents)
	}
	return count, nil
}

func returnsPageError(ctx context.Context, paginator *s3.ListObjectsV2Paginator) (int, error) {
	count := 0
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return 0, err
		}
		count += len(page.Contents)
	}
	return count, nil
}

func choosesOnePage(ctx context.Context, paginator *s3.ListObjectsV2Paginator) *s3.ListObjectsV2Output {
	if paginator.HasMorePages() {
		page, _ := paginator.NextPage(ctx)
		return page
	}
	return nil
}
