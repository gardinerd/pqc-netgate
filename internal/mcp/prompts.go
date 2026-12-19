// SPDX-FileCopyrightText: 2026 Daniel Gardiner
// SPDX-License-Identifier: Apache-2.0
//go:build mcp

package mcp

import (
	"encoding/json"
	"fmt"
	"time"
)

// The longest window a caller may ask for.
const maxWindowLength = 32

// PromptArgument is one argument a prompt takes.
type PromptArgument struct {
	// Name is the name of the argument.
	Name string `json:"name"`
	// Description explains what it is for.
	Description string `json:"description"`
	// Required says that the prompt cannot be built without it.
	Required bool `json:"required,omitempty"`
	// Default is the value the argument takes when the caller leaves it
	// out.
	Default string
	// validate checks one value of the argument. A prompt whose argument
	// has no validator accepts any value.
	validate func(string) error
}

// Prompt is one starter prompt.
type Prompt struct {
	// Name is the name the client asks for.
	Name string
	// Description explains what the prompt asks for.
	Description string
	// Arguments are the arguments it takes.
	Arguments []PromptArgument
	// Template is the text of the prompt. The value of the window is put
	// in the place of the numbered verb.
	Template string
}

// describe renders the prompt the way the protocol wants it.
func (p *Prompt) describe() map[string]any {
	arguments := make([]map[string]any, 0, len(p.Arguments))
	for _, argument := range p.Arguments {
		arguments = append(arguments, map[string]any{
			"name":        argument.Name,
			"description": argument.Description,
			"required":    argument.Required,
		})
	}
	return map[string]any{
		"name":        p.Name,
		"description": p.Description,
		"arguments":   arguments,
	}
}

// render builds the text of the prompt from the arguments.
//
// Every value that came from the caller is checked against the shape it
// claims to have before it reaches the text, and the text that goes to the
// model quotes it, so that a value cannot become an instruction.
func (p *Prompt) render(args map[string]string) (string, error) {
	values := make([]any, 0, len(p.Arguments))
	for _, argument := range p.Arguments {
		value := args[argument.Name]
		if value == "" {
			value = argument.Default
		}
		if argument.validate != nil {
			if err := argument.validate(value); err != nil {
				return "", invalidParams("the argument %q: %s", argument.Name, err.Error())
			}
		}
		values = append(values, value)
	}
	return fmt.Sprintf(p.Template, values...), nil
}

// buildPrompts returns the starter prompts.
func buildPrompts(s *Server) []*Prompt {
	return []*Prompt{
		{
			Name:        "pqc_posture_review",
			Description: "Reviews the posture report and names the processes that still speak only classical cryptography.",
			Arguments: []PromptArgument{
				{Name: "since", Description: "the window the review covers, such as 24h", Default: "24h", validate: validateWindow},
			},
			Template: `Review the post-quantum posture of this host over the last %[1]q.

Call pqc_report with since=%[1]q and group_by=process, then pqc_stats for the counters.

Name the processes whose flows are still classical, say how many flows each of them
made, and say whether the daemon blocked any of them. Do not change anything: this
is a review.`,
		},
		{
			Name:        "pqc_downgrade_triage",
			Description: "Finds the endpoints that were pinned and then seen negotiating something classical, and says whether the daemon blocked them.",
			Arguments: []PromptArgument{
				{Name: "since", Description: "the window the triage covers, such as 24h", Default: "24h", validate: validateWindow},
			},
			Template: `Triage the downgrades on this host over the last %[1]q.

Call pqc_ratchet_list for the endpoints the daemon has pinned as post-quantum
capable, then pqc_report with since=%[1]q and group_by=sni for what it has seen since.

For every endpoint that was pinned and then seen speaking classical cryptography,
say which process did it and whether the daemon blocked the flow. Do not change
anything: this is a triage.`,
		},
		{
			Name:        "pqc_mlkem_readiness",
			Description: "Says how much of the estate is ready for hybrid key exchange, and what would move the number.",
			Arguments: []PromptArgument{
				{Name: "since", Description: "the window the readiness figure covers, such as 24h", Default: "24h", validate: validateWindow},
			},
			Template: `Say how much of this estate is ready for hybrid key exchange over the last %[1]q.

Call pqc_report with since=%[1]q and group_by=process, and pqc_cbom_export for the
algorithms the estate actually negotiated.

Give the share of flows that negotiated a post-quantum key exchange, name the
processes that hold it back, and say what would move the number. Do not change
anything: this is a readiness assessment.`,
		},
	}
}

// validateWindow checks that a window is a duration the daemon can read.
//
// The value reaches the text the model reads, so it is checked against the
// shape it claims to have: a duration, of a sane length, and not in the past.
func validateWindow(value string) error {
	if value == "" {
		return nil
	}
	if len(value) > maxWindowLength {
		return fmt.Errorf("it must be at most %d characters long", maxWindowLength)
	}
	duration, err := time.ParseDuration(value)
	if err != nil {
		return fmt.Errorf("it must be a duration, such as 24h")
	}
	if duration <= 0 {
		return fmt.Errorf("it must be a positive duration")
	}
	return nil
}

// listPrompts answers the prompt table.
func (s *Server) listPrompts() (any, error) {
	prompts := make([]map[string]any, 0, len(s.prompts))
	for _, prompt := range s.prompts {
		prompts = append(prompts, prompt.describe())
	}
	return map[string]any{"prompts": prompts}, nil
}

// getPrompt answers a request for one prompt.
func (s *Server) getPrompt(request *Request) (any, error) {
	var params struct {
		Name      string            `json:"name"`
		Arguments map[string]string `json:"arguments"`
	}
	if len(request.Params) == 0 {
		return nil, invalidParams("the request has no arguments")
	}
	if err := json.Unmarshal(request.Params, &params); err != nil {
		return nil, invalidParams("the arguments could not be read: %s", err.Error())
	}
	if params.Name == "" {
		return nil, invalidParams("the request has no prompt name")
	}
	prompt := s.prompt(params.Name)
	if prompt == nil {
		return nil, invalidParams("there is no prompt named %q", params.Name)
	}
	for _, argument := range prompt.Arguments {
		if argument.Required {
			if _, ok := params.Arguments[argument.Name]; !ok {
				return nil, invalidParams("the argument %q is required", argument.Name)
			}
		}
	}
	text, err := prompt.render(params.Arguments)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"description": prompt.Description,
		"messages": []map[string]any{{
			"role": "user",
			"content": map[string]any{
				"type": "text",
				"text": text,
			},
		}},
	}, nil
}

// prompt returns the prompt with a name, or nothing.
func (s *Server) prompt(name string) *Prompt {
	for _, prompt := range s.prompts {
		if prompt.Name == name {
			return prompt
		}
	}
	return nil
}
