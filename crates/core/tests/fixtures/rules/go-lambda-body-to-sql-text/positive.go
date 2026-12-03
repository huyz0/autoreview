package main

import (
	"database/sql"
	"github.com/aws/aws-lambda-go/events"
	"github.com/aws/aws-lambda-go/lambda"
)

var db *sql.DB

func report(event events.APIGatewayProxyRequest) {
	input := event.Body
	query := "select " + input
	_, _ = db.Query(query)
}

func main() {
	lambda.Start(report)
}
