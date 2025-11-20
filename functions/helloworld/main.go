package main

import (
	"context"
	"fmt"
	"log/slog"

	fdk "github.com/CrowdStrike/foundry-fn-go"
)

func main() {
	fdk.Run(context.Background(), newHandler)
}

// Example request payload definition
// Replace with your payload definition and update the input schema to match
type exampleReq struct {
	Name string `json:"name"`
}

func newHandler(_ context.Context, _ *slog.Logger, _ fdk.SkipCfg) fdk.Handler {
	m := fdk.NewMux()

	// Handler handler
	m.Post("/helloworld", fdk.HandleFnOf(func(ctx context.Context, r fdk.RequestOf[exampleReq]) fdk.Response {

		// Replace the following example code with your handler code

		// Demonstrates how to validate the request body if your handler requires input payload
		if r.Body.Name == "" {
			// This example expects 'name' field in the request body and returns
			//an error response (400 - Bad Request) if not provided by the caller
			return fdk.ErrResp(fdk.APIError{
				Code:    400,
				Message: "missing name from request body",
			})
		}

		// Demonstrates how to return a success response with JSON body
		// Replace with your response and update the output schema to match
		return fdk.Response{
			Code: 200,
			Body: fdk.JSON(map[string]string{
				"greeting": fmt.Sprintf("Hello %s! It is nice to see you.", r.Body.Name),
			}),
		}
	}))
	return m
}
