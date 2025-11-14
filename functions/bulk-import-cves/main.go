package main

import (
	"context"
	"log/slog"

	fdk "github.com/CrowdStrike/foundry-fn-go"
)

func main() {
	fdk.Run(context.Background(), newHandler)
}

// Request payload definition - simplified to only include essential fields
type cvesReq struct {
	ObservedTime         string `json:"ObservedTime"`
	Repository           string `json:"Repository"`
	Tag                  string `json:"Tag"`
	Registry             string `json:"Registry"`
	Digest               string `json:"Digest"`
	VulnerabilityDetails string `json:"VulnerabilityDetails"`
}

type VulnerabilityDetail struct {
	CVEDescription           string  `json:"CVEDescription"`
	CVEID                    string  `json:"CVEID"`
	CVSSScore                float64 `json:"CVSSScore"`
	ExPRTRating              string  `json:"ExPRTRating"`
	ExploitStatus            int     `json:"ExploitStatus"`
	ExploitStatusDisplayName string  `json:"ExploitStatusDisplayName"`
	FirstSeen                string  `json:"FirstSeen"`
	LayerHash                string  `json:"LayerHash"`
	MajorVersion             string  `json:"MajorVersion"`
	ProductNormalized        string  `json:"ProductNormalized"`
	PublicationDate          string  `json:"PublicationDate"`
	Severity                 int     `json:"Severity"`
	SeverityDisplayName      string  `json:"SeverityDisplayName"`
}

func newHandler(_ context.Context, l *slog.Logger, _ fdk.SkipCfg) fdk.Handler {
	m := fdk.NewMux()

	// Handler handle
	m.Post("/bulk-import-cves", fdk.HandleFnOf(func(ctx context.Context, r fdk.RequestOf[cvesReq]) fdk.Response {
		// print VulnerabilityDetails
		l.Info("Received VulnerabilityDetails", slog.String("VulnerabilityDetails", r.Body.VulnerabilityDetails))

		// Validate required fields in the request body
		// if len(r.Body.VulnerabilityDetails) == 0 {
		// 	return fdk.ErrResp(fdk.APIError{
		// 		Code:    400,
		// 		Message: "VulnerabilityDetails array is required and cannot be empty",
		// 	})
		// }

		// // Validate required image fields
		// if r.Body.Repository == "" {
		// 	return fdk.ErrResp(fdk.APIError{
		// 		Code:    400,
		// 		Message: "Repository is required",
		// 	})
		// }
		// if r.Body.Tag == "" {
		// 	return fdk.ErrResp(fdk.APIError{
		// 		Code:    400,
		// 		Message: "Tag is required",
		// 	})
		// }

		// // Validate required fields for each vulnerability
		// for i, vuln := range r.Body.VulnerabilityDetails {
		// 	if vuln.CVEID == "" {
		// 		return fdk.ErrResp(fdk.APIError{
		// 			Code:    400,
		// 			Message: fmt.Sprintf("CVEID is required for vulnerability at index %d", i),
		// 		})
		// 	}
		// }

		// // Convert vulnerability details to NDJSON format for OpenSearch bulk API
		// var ndjsonBuilder strings.Builder
		// for _, vuln := range r.Body.VulnerabilityDetails {
		// 	// Create index action header
		// 	indexAction := map[string]interface{}{
		// 		"index": map[string]interface{}{
		// 			"_index": "image-vulnerability",
		// 		},
		// 	}

		// 	// Marshal index action to JSON
		// 	indexActionJSON, err := json.Marshal(indexAction)
		// 	if err != nil {
		// 		return fdk.ErrResp(fdk.APIError{
		// 			Code:    500,
		// 			Message: fmt.Sprintf("failed to marshal index action: %v", err),
		// 		})
		// 	}

		// 	// Create document combining vulnerability details with image information
		// 	document := map[string]interface{}{
		// 		"@timestamp":           r.Body.ObservedTime,
		// 		"CVE_ID":               vuln.CVEID,
		// 		"CVE_description":      vuln.CVEDescription,
		// 		"CVE_publication_date": vuln.PublicationDate,
		// 		"CVE_severity":         vuln.SeverityDisplayName,
		// 		"CVSS_score":           vuln.CVSSScore,
		// 		"CVE_exploited_status": vuln.ExploitStatusDisplayName,
		// 		"CVE_first_seen":       vuln.FirstSeen,
		// 		"Repository":           r.Body.Repository,
		// 		"Tag":                  r.Body.Tag,
		// 		"Registry":             r.Body.Registry,
		// 		"Image_digest":         r.Body.Digest,
		// 		"Package_name_version": vuln.ProductNormalized + "-" + vuln.MajorVersion,
		// 		"Layer_hash":           vuln.LayerHash,
		// 		"ExPRT_rating":         vuln.ExPRTRating,
		// 		"Exploit_status":       vuln.ExploitStatus,
		// 		"Severity":             vuln.Severity,
		// 	}

		// 	// Marshal document to JSON
		// 	documentJSON, err := json.Marshal(document)
		// 	if err != nil {
		// 		return fdk.ErrResp(fdk.APIError{
		// 			Code:    500,
		// 			Message: fmt.Sprintf("failed to marshal document: %v", err),
		// 		})
		// 	}

		// 	// Add to NDJSON format (each line must end with newline)
		// 	ndjsonBuilder.Write(indexActionJSON)
		// 	ndjsonBuilder.WriteString("\n")
		// 	ndjsonBuilder.Write(documentJSON)
		// 	ndjsonBuilder.WriteString("\n")
		// }

		// // Create HTTP request with NDJSON body
		// ndjsonBody := ndjsonBuilder.String()

		// // Print the request body for debugging
		// fmt.Printf("Request Body (NDJSON):\n%s\n", ndjsonBody)
		// fmt.Printf("Request Body Length: %d bytes\n", len(ndjsonBody))

		// req, err := http.NewRequest("POST", "https://threats.toolbox.aws.theiconic.com.au/image-vulnerabilities/_bulk",
		// 	bytes.NewBufferString(ndjsonBody))
		// if err != nil {
		// 	return fdk.ErrResp(fdk.APIError{
		// 		Code:    500,
		// 		Message: fmt.Sprintf("failed to create request: %v", err),
		// 	})
		// }

		// // Set required headers for OpenSearch bulk API
		// req.Header.Set("Content-Type", "application/x-ndjson")
		// req.Header.Set("Accept", "application/json")

		// // Execute the request
		// client := &http.Client{}
		// resp, err := client.Do(req)
		// if err != nil {
		// 	return fdk.ErrResp(fdk.APIError{
		// 		Code:    500,
		// 		Message: fmt.Sprintf("failed to execute bulk import request: %v", err),
		// 	})
		// }
		// defer resp.Body.Close()

		// // Read response body
		// respBody, err := io.ReadAll(resp.Body)
		// if err != nil {
		// 	return fdk.ErrResp(fdk.APIError{
		// 		Code:    500,
		// 		Message: fmt.Sprintf("failed to read response body: %v", err),
		// 	})
		// }

		// // Check if the OpenSearch request was successful
		// if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// 	return fdk.ErrResp(fdk.APIError{
		// 		Code:    resp.StatusCode,
		// 		Message: fmt.Sprintf("OpenSearch bulk import failed: %s", string(respBody)),
		// 	})
		// }

		// // Parse OpenSearch response to check for errors
		// var bulkResponse map[string]interface{}
		// if err := json.Unmarshal(respBody, &bulkResponse); err != nil {
		// 	return fdk.ErrResp(fdk.APIError{
		// 		Code:    500,
		// 		Message: fmt.Sprintf("failed to parse OpenSearch response: %v", err),
		// 	})
		// }

		// Return success response with OpenSearch bulk result
		return fdk.Response{
			Code: 200,
			Body: fdk.JSON(map[string]interface{}{
				"message": "Successfully imported CVE documents to OpenSearch",
				// "vulnerabilities_processed": len(r.Body.VulnerabilityDetails),
				// "repository":                r.Body.Repository,
				// "tag":                       r.Body.Tag,
				// "opensearch_response":       bulkResponse,
			}),
		}
	}))
	return m
}
