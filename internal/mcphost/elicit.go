package mcphost

import (
	"encoding/json"
	"maps"
	"slices"

	"github.com/mark3labs/mcp-go/mcp"
)

var elicitFormats = []string{"", "email", "uri", "date", "date-time"}

func elicitFields(p mcp.ElicitationParams) ([]ElicitField, bool) {
	if p.Mode != "" && p.Mode != mcp.ElicitationModeForm {
		return nil, false
	}
	raw, err := json.Marshal(p.RequestedSchema)
	var schema struct {
		Type       string                     `json:"type"`
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	}
	if err != nil || json.Unmarshal(raw, &schema) != nil || schema.Type != "object" {
		return nil, false
	}
	fields := make([]ElicitField, 0, len(schema.Properties))
	for _, name := range slices.Sorted(maps.Keys(schema.Properties)) {
		var prop struct {
			Type        string   `json:"type"`
			Title       string   `json:"title"`
			Description string   `json:"description"`
			Format      string   `json:"format"`
			Enum        []any    `json:"enum"`
			EnumNames   []string `json:"enumNames"`
			OneOf       []struct {
				Const any    `json:"const"`
				Title string `json:"title"`
			} `json:"oneOf"`
			Items *struct {
				Type  string `json:"type"`
				Enum  []any  `json:"enum"`
				AnyOf []struct {
					Const any    `json:"const"`
					Title string `json:"title"`
				} `json:"anyOf"`
			} `json:"items"`
			Default   any      `json:"default"`
			Minimum   *float64 `json:"minimum"`
			Maximum   *float64 `json:"maximum"`
			MinLength *int     `json:"minLength"`
			MaxLength *int     `json:"maxLength"`
			MinItems  *int     `json:"minItems"`
			MaxItems  *int     `json:"maxItems"`
		}
		if json.Unmarshal(schema.Properties[name], &prop) != nil {
			return nil, false
		}
		f := ElicitField{Name: name, Title: prop.Title, Description: prop.Description, Kind: prop.Type, Default: prop.Default,
			Min: prop.Minimum, Max: prop.Maximum, MinLength: prop.MinLength, MaxLength: prop.MaxLength, Required: slices.Contains(schema.Required, name)}
		switch prop.Type {
		case "number", "integer", "boolean":
		case "string":
			if !slices.Contains(elicitFormats, prop.Format) {
				return nil, false
			}
			f.Format = prop.Format
			switch {
			case len(prop.Enum) > 0:
				if len(prop.EnumNames) != 0 && len(prop.EnumNames) != len(prop.Enum) {
					return nil, false
				}
				for i, v := range prop.Enum {
					value, ok := v.(string)
					if !ok {
						return nil, false
					}
					title := value
					if len(prop.EnumNames) > 0 {
						title = prop.EnumNames[i]
					}
					f.Options = append(f.Options, ElicitOption{Value: value, Title: title})
				}
				f.Kind = "enum"
			case len(prop.OneOf) > 0:
				for _, o := range prop.OneOf {
					value, ok := o.Const.(string)
					if !ok {
						return nil, false
					}
					title := o.Title
					if title == "" {
						title = value
					}
					f.Options = append(f.Options, ElicitOption{Value: value, Title: title})
				}
				f.Kind = "enum"
			}
		case "array":
			items := prop.Items
			if items == nil || (items.Type != "" && items.Type != "string") {
				return nil, false
			}
			switch {
			case len(items.Enum) > 0:
				for _, v := range items.Enum {
					value, ok := v.(string)
					if !ok {
						return nil, false
					}
					f.Options = append(f.Options, ElicitOption{Value: value, Title: value})
				}
			case len(items.AnyOf) > 0:
				for _, o := range items.AnyOf {
					value, ok := o.Const.(string)
					if !ok {
						return nil, false
					}
					title := o.Title
					if title == "" {
						title = value
					}
					f.Options = append(f.Options, ElicitOption{Value: value, Title: title})
				}
			default:
				return nil, false
			}
			f.Kind, f.MinItems, f.MaxItems = "multiselect", prop.MinItems, prop.MaxItems
		default:
			return nil, false
		}
		fields = append(fields, f)
	}
	return fields, true
}
