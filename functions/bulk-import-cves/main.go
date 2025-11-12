package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	fdk "github.com/CrowdStrike/foundry-fn-go"
)

func main() {
	fdk.Run(context.Background(), newHandler)
}

// Example request payload definition
// Replace with your payload definition and update the input schema to match
type cvesReq struct {
	Items []struct {
		Timestamp          string `json:"@timestamp"`
		BaseOS             string `json:"Base_OS"`
		BusinessImpact     string `json:"Business_impact"`
		BusinessUnit       string `json:"Business_unit"`
		CPSRating          string `json:"CPS_Rating"`
		CVEFirstSeen       string `json:"CVE_First_seen"`
		CVEID              string `json:"CVE_ID"`
		CVEDescription     string `json:"CVE_description"`
		CVEExploitedStatus string `json:"CVE_exploited_status"`
		CVEPublicationDate string `json:"CVE_publication_date"`
		CVESeverity        string `json:"CVE_severity"`
		CVSSScore          string `json:"CVSS_score"`
		Environment        string `json:"Environment"`
		FirstAssessed      string `json:"First_assessed"`
		Groups             string `json:"Groups"`
		ImageID            string `json:"Image_ID"`
		ImageBuildDate     string `json:"Image_build_date"`
		ImageDigest        string `json:"Image_digest"`
		IsBaseImage        string `json:"Is_Base_Image"`
		LastAssessed       string `json:"Last_assessed"`
		PackageNameVersion string `json:"Package_name_version"`
		PackagesImpacted   int    `json:"Packages_impacted"`
		Registry           string `json:"Registry"`
		Repository         string `json:"Repository"`
		Source             string `json:"Source"`
		StartedContainers  int    `json:"Started_containers"`
		StoppedContainers  int    `json:"Stopped_containers"`
		Tag                string `json:"Tag"`
	} `json:"items"`
}

func newHandler(_ context.Context, _ *slog.Logger, _ fdk.SkipCfg) fdk.Handler {
	m := fdk.NewMux()

	// Handler handle
	m.Post("/bulk-import-cves", fdk.HandleFnOf(func(ctx context.Context, r fdk.RequestOf[cvesReq]) fdk.Response {
		// Validate required fields in the request body
		if len(r.Body.Items) == 0 {
			return fdk.ErrResp(fdk.APIError{
				Code:    400,
				Message: "items array is required and cannot be empty",
			})
		}

		// Validate required fields for each item
		for i, item := range r.Body.Items {
			if item.Timestamp == "" {
				return fdk.ErrResp(fdk.APIError{
					Code:    400,
					Message: fmt.Sprintf("@timestamp is required for item at index %d", i),
				})
			}
			if item.CVEID == "" {
				return fdk.ErrResp(fdk.APIError{
					Code:    400,
					Message: fmt.Sprintf("CVE_ID is required for item at index %d", i),
				})
			}
			if item.Repository == "" {
				return fdk.ErrResp(fdk.APIError{
					Code:    400,
					Message: fmt.Sprintf("Repository is required for item at index %d", i),
				})
			}
			if item.Tag == "" {
				return fdk.ErrResp(fdk.APIError{
					Code:    400,
					Message: fmt.Sprintf("Tag is required for item at index %d", i),
				})
			}
		}

		// Convert items to NDJSON format for OpenSearch bulk API
		var ndjsonBuilder strings.Builder
		for _, item := range r.Body.Items {
			// Create index action header
			indexAction := map[string]interface{}{
				"index": map[string]interface{}{
					"_index": "image-vulnerability",
				},
			}

			// Marshal index action to JSON
			indexActionJSON, err := json.Marshal(indexAction)
			if err != nil {
				return fdk.ErrResp(fdk.APIError{
					Code:    500,
					Message: fmt.Sprintf("failed to marshal index action: %v", err),
				})
			}

			// Marshal document to JSON
			documentJSON, err := json.Marshal(item)
			if err != nil {
				return fdk.ErrResp(fdk.APIError{
					Code:    500,
					Message: fmt.Sprintf("failed to marshal document: %v", err),
				})
			}

			// Add to NDJSON format (each line must end with newline)
			ndjsonBuilder.Write(indexActionJSON)
			ndjsonBuilder.WriteString("\n")
			ndjsonBuilder.Write(documentJSON)
			ndjsonBuilder.WriteString("\n")
		}

		// Create HTTP request with NDJSON body
		ndjsonBody := ndjsonBuilder.String()

		// Print the request body for debugging
		fmt.Printf("Request Body (NDJSON):\n%s\n", ndjsonBody)
		fmt.Printf("Request Body Length: %d bytes\n", len(ndjsonBody))

		req, err := http.NewRequest("POST", "https://threats.toolbox.aws.theiconic.com.au/image-vulnerabilities/_bulk",
			bytes.NewBufferString(ndjsonBody))
		if err != nil {
			return fdk.ErrResp(fdk.APIError{
				Code:    500,
				Message: fmt.Sprintf("failed to create request: %v", err),
			})
		}

		// Set required headers for OpenSearch bulk API
		req.Header.Set("Content-Type", "application/x-ndjson")
		req.Header.Set("Accept", "application/json")

		// Execute the request
		client := &http.Client{}
		resp, err := client.Do(req)
		if err != nil {
			return fdk.ErrResp(fdk.APIError{
				Code:    500,
				Message: fmt.Sprintf("failed to execute bulk import request: %v", err),
			})
		}
		defer resp.Body.Close()

		// Read response body
		respBody, err := io.ReadAll(resp.Body)
		if err != nil {
			return fdk.ErrResp(fdk.APIError{
				Code:    500,
				Message: fmt.Sprintf("failed to read response body: %v", err),
			})
		}

		// Check if the OpenSearch request was successful
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fdk.ErrResp(fdk.APIError{
				Code:    resp.StatusCode,
				Message: fmt.Sprintf("OpenSearch bulk import failed: %s", string(respBody)),
			})
		}

		// Parse OpenSearch response to check for errors
		var bulkResponse map[string]interface{}
		if err := json.Unmarshal(respBody, &bulkResponse); err != nil {
			return fdk.ErrResp(fdk.APIError{
				Code:    500,
				Message: fmt.Sprintf("failed to parse OpenSearch response: %v", err),
			})
		}

		// Return success response with OpenSearch bulk result
		return fdk.Response{
			Code: 200,
			Body: fdk.JSON(map[string]interface{}{
				"message":             "Successfully imported CVE documents to OpenSearch",
				"items_processed":     len(r.Body.Items),
				"opensearch_response": bulkResponse,
			}),
		}
	}))
	return m
}
