package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/gobha-me/arcadectl/internal/games/sevendays"
	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
)

func main() {
	definition := sevendays.Definition()
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(definition.SettingsSchema))
	if err != nil { panic(err) }
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource("adapter.json", document); err != nil { panic(err) }
	schema, err := compiler.Compile("adapter.json")
	if err != nil { panic(err) }
	for _, sample := range []struct{ label, raw string }{
		{"name C1 control", `{"name":"line\u0085break","visibility":"unlisted"}`},
		{"description C1 control", `{"name":"x","description":"line\u0085break","visibility":"unlisted"}`},
		{"name paragraph separator", `{"name":"line\u2029break","visibility":"unlisted"}`},
		{"description line separator", `{"name":"x","description":"line\u2028break","visibility":"unlisted"}`},
	} {
		value, err := jsonschema.UnmarshalJSON(strings.NewReader(sample.raw))
		if err != nil { panic(err) }
		_, rendererError := definition.RenderSettingsFiles(json.RawMessage(sample.raw))
		fmt.Printf("%s: schema accepts=%t renderer accepts=%t\n", sample.label, schema.Validate(value) == nil, rendererError == nil)
	}
}
