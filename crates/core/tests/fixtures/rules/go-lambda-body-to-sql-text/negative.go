package main

import (
	"database/sql"
	"github.com/aws/aws-lambda-go/events"
	"github.com/aws/aws-lambda-go/lambda"
)

var db *sql.DB

func report(event events.APIGatewayProxyRequest) {
	input := event.Body
	_, _ = db.Query("select $1", input)
}

func main() {
	lambda.Start(report)
}
