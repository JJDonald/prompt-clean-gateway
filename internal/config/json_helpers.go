package config

import (
	"encoding/json"
	"strings"

	"prompt-clean-gateway/internal/rules"
)

func setRuleIDInJSON(raw []byte, ruleID string) ([]byte, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, &rules.ValidationError{Message: "rule payload must be a JSON object: " + err.Error()}
	}
	if obj == nil {
		return nil, &rules.ValidationError{Message: "rule payload must be a JSON object"}
	}
	idBytes, err := rules.MarshalNoEscape(ruleID)
	if err != nil {
		return nil, err
	}
	obj["id"] = json.RawMessage(idBytes)
	return rules.MarshalNoEscape(obj)
}

func ensureRuleIDInJSON(raw []byte, genID func() string) (patched []byte, hadExplicitID bool, err error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, false, err
	}
	if obj == nil {
		return nil, false, &rules.ValidationError{Message: "rule payload must be a JSON object"}
	}
	if existingRaw, ok := obj["id"]; ok {
		var existing string
		if uErr := json.Unmarshal(existingRaw, &existing); uErr == nil && strings.TrimSpace(existing) != "" {
			return raw, true, nil
		}
	}
	idBytes, err := rules.MarshalNoEscape(genID())
	if err != nil {
		return nil, false, err
	}
	obj["id"] = json.RawMessage(idBytes)
	out, err := rules.MarshalNoEscape(obj)
	return out, false, err
}
