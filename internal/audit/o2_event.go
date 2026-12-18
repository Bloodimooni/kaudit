package audit

import (
	"encoding/json"
	"strings"
)

// Preserve a filelog body verbatim. Flattened hits need their nested audit
// objects restored for the JSON-lines reader, detail view, and JSONL export.
func o2Line(hit map[string]json.RawMessage) []byte {
	var body string
	if raw := hit["body"]; len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, &body) == nil {
		return []byte(body)
	}
	event := make(map[string]any)
	for key, value := range hit {
		// Some streams store arrays as JSON-encoded strings.
		if strings.EqualFold(key, "sourceIPs") || strings.EqualFold(key, "user_groups") {
			var array string
			if value[0] == '"' && json.Unmarshal(value, &array) == nil && json.Valid([]byte(array)) {
				value = json.RawMessage(array)
			}
		}
		outer, field, nested := strings.Cut(key, "_")
		switch strings.ToLower(outer) {
		case "user", "impersonateduser", "objectref", "responsestatus", "annotations":
			if !nested {
				continue
			}
			// The Collector or stream can normalize punctuation in field names.
			if outer == "annotations" && field == "authorization_k8s_io_decision" {
				field = "authorization.k8s.io/decision"
			}
			obj, _ := event[outer].(map[string]json.RawMessage)
			if obj == nil {
				obj = make(map[string]json.RawMessage)
				event[outer] = obj
			}
			obj[field] = value
		case "auditid", "stage", "requesturi", "verb", "sourceips", "useragent", "requestreceivedtimestamp", "stagetimestamp", "level", "kind", "apiversion":
			if !nested {
				event[key] = value
			}
		}
	}
	if _, ok := event["annotations"]; !ok && hit["annotations"] != nil {
		event["annotations"] = hit["annotations"]
	}
	if len(event) == 0 {
		return []byte("invalid audit record")
	}
	line, _ := json.Marshal(event) // values came from a decoded JSON object
	return line
}
