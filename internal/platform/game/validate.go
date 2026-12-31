// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package game

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	jsonschema "github.com/santhosh-tekuri/jsonschema/v6"
	"k8s.io/apimachinery/pkg/util/validation"
)

var (
	idPattern             = regexp.MustCompile(`^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$`)
	namePattern           = regexp.MustCompile(`^[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?$`)
	digestPattern         = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	hostLabel             = regexp.MustCompile(`^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$`)
	repositoryNamePattern = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)*$`)
	versionTokenPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	tagPattern            = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
)

// ConfigurationVolumeName is reserved for the platform's configuration volume.
const ConfigurationVolumeName = "arcadectl-configuration"

// RuntimeScratchVolumeName is reserved when the adapter declares runtime scratch.
const RuntimeScratchVolumeName = "arcadectl-runtime-scratch"

const (
	platformMountRoot          = "/arcadectl"
	maxRecoveryMountPathLength = 256 // DataPathIdentity.MountPath MaxLength
	maxPlayerEndpoints         = 16
	maxPersistentPaths         = 16
	maxVersionLength           = 64
	maxVersionPattern          = 256
	maxTagPrefix               = 64
)

// Validate checks the complete adapter definition before it can enter a
// catalog or influence a cluster mutation.
func (d Definition) Validate() error {
	_, err := d.ValidateAndCompileSettings()
	return err
}

// ValidateAndCompileSettings validates the definition and returns its compiled
// schema for callers that also need to validate a server's settings.
func (d Definition) ValidateAndCompileSettings() (*jsonschema.Schema, error) {
	if !idPattern.MatchString(d.ID) {
		return nil, errors.New("game id must be a lowercase DNS label")
	}
	if strings.TrimSpace(d.DisplayName) == "" {
		return nil, errors.New("display name is required")
	}
	if err := validateRepository(d.ImageRepository); err != nil {
		return nil, err
	}
	if err := validateVersionPolicy(d.VersionPolicy); err != nil {
		return nil, err
	}
	if err := validateEndpoints(d.Endpoints, d.ReadinessEndpoint, d.ReadinessMode); err != nil {
		return nil, err
	}
	if seconds := d.ShutdownGraceSeconds; seconds != nil && (*seconds < 30 || *seconds > 300) {
		return nil, errors.New("shutdownGraceSeconds must be between 30 and 300")
	}
	recovery := d.Capabilities.ColdBackup || d.Capabilities.Restore
	if err := validatePersistentPaths(d.PersistentPaths, recovery); err != nil {
		return nil, err
	}
	if d.RuntimeScratch != nil {
		if err := validateRuntimeScratch(*d.RuntimeScratch, d.PersistentPaths); err != nil {
			return nil, err
		}
	}
	if err := validateRuntimeIdentity(d.RuntimeIdentity); err != nil {
		return nil, err
	}
	if recovery && len(d.PersistentPaths) == 0 {
		return nil, errors.New("backup and restore capabilities require persistent paths")
	}
	if d.Capabilities.Restore && !d.Capabilities.ColdBackup {
		return nil, errors.New("restore capability requires cold backup capability")
	}
	schema, err := compileSettingsSchema(d.SettingsSchema)
	if err != nil {
		return nil, err
	}
	if err := validateConfigurationTargets(d.ConfigurationTargets, d.PersistentPaths); err != nil {
		return nil, err
	}
	if d.RenderSettings == nil {
		return nil, errors.New("settings renderer is required")
	}
	return schema, nil
}

func validateRuntimeIdentity(identity RuntimeIdentity) error {
	const maxLinuxID = int64(1<<31 - 2)
	if identity.UserID <= 0 || identity.UserID > maxLinuxID {
		return errors.New("runtime user ID must be a positive Linux ID")
	}
	if identity.GroupID <= 0 || identity.GroupID > maxLinuxID {
		return errors.New("runtime group ID must be a positive Linux ID")
	}
	if identity.FSGroup <= 0 || identity.FSGroup > maxLinuxID {
		return errors.New("runtime filesystem group ID must be a positive Linux ID")
	}
	return nil
}

func validateRepository(repository string) error {
	if repository == "" || strings.TrimSpace(repository) != repository {
		return errors.New("image repository is required and cannot contain surrounding whitespace")
	}
	if strings.Contains(repository, "@") {
		return errors.New("image repository must not contain a digest")
	}
	if len(repository) > 255 || strings.ContainsAny(repository, "\t\r\n@?#\\") || strings.Contains(repository, "://") {
		return errors.New("image repository must be a bounded registry host and repository name without a scheme, tag, or digest")
	}
	hostPort, name, found := strings.Cut(repository, "/")
	if !found || hostPort == "" || !repositoryNamePattern.MatchString(name) {
		return errors.New("image repository must contain a valid registry host and lowercase repository name")
	}
	host := hostPort
	if strings.Contains(hostPort, ":") {
		var port string
		var err error
		host, port, err = net.SplitHostPort(hostPort)
		if err != nil || host == "" {
			return errors.New("image repository registry port is invalid")
		}
		value, err := strconv.ParseUint(port, 10, 16)
		if err != nil || value == 0 {
			return errors.New("image repository registry port is invalid")
		}
	}
	if net.ParseIP(host) == nil {
		labels := strings.Split(host, ".")
		for _, label := range labels {
			if !hostLabel.MatchString(label) {
				return errors.New("image repository registry host is invalid")
			}
		}
	}
	return nil
}

func validateVersionPolicy(policy *VersionPolicy) error {
	if policy == nil {
		return nil
	}
	compiled, err := compileVersionPattern(policy.Pattern)
	if err != nil {
		return errors.New("version policy pattern must be a bounded anchored regular expression")
	}
	if compiled.MatchString("") {
		return errors.New("version policy pattern must be a valid non-empty anchored regular expression")
	}
	if len(policy.TagPrefix) > maxTagPrefix || policy.TagPrefix != "" && !tagPattern.MatchString(policy.TagPrefix) {
		return errors.New("version policy tag prefix must use bounded OCI tag characters")
	}
	return nil
}

func compileVersionPattern(pattern string) (*regexp.Regexp, error) {
	if len(pattern) < 2 || len(pattern) > maxVersionPattern || !strings.HasPrefix(pattern, "^") || !strings.HasSuffix(pattern, "$") {
		return nil, errors.New("version pattern is not bounded and anchored")
	}
	// Group the adapter expression inside platform-owned anchors so an internal
	// alternation cannot accidentally make only one branch anchored.
	return regexp.Compile(`^(?:` + pattern[1:len(pattern)-1] + `)$`)
}

func validateEndpoints(endpoints []Endpoint, readiness string, readinessMode ReadinessMode) error {
	if len(endpoints) == 0 {
		return errors.New("at least one endpoint is required")
	}
	names := make(map[string]Endpoint, len(endpoints))
	type portKey struct {
		protocol Protocol
		port     uint16
	}
	ports := make(map[portKey]string, len(endpoints))
	playerCount := 0
	for _, endpoint := range endpoints {
		if !namePattern.MatchString(endpoint.Name) {
			return fmt.Errorf("endpoint %q must have a lowercase DNS-label name", endpoint.Name)
		}
		if problems := validation.IsValidPortName(endpoint.Name); len(problems) != 0 {
			return fmt.Errorf("endpoint %q must have a valid IANA service name: %s", endpoint.Name, strings.Join(problems, "; "))
		}
		if _, exists := names[endpoint.Name]; exists {
			return fmt.Errorf("endpoint name %q is duplicated", endpoint.Name)
		}
		if endpoint.Protocol != ProtocolTCP && endpoint.Protocol != ProtocolUDP {
			return fmt.Errorf("endpoint %q has unsupported protocol %q", endpoint.Name, endpoint.Protocol)
		}
		if endpoint.ContainerPort == 0 {
			return fmt.Errorf("endpoint %q has an invalid zero port", endpoint.Name)
		}
		key := portKey{protocol: endpoint.Protocol, port: endpoint.ContainerPort}
		if previous, exists := ports[key]; exists {
			return fmt.Errorf("endpoint %q duplicates %s port %d of endpoint %q", endpoint.Name, endpoint.Protocol, endpoint.ContainerPort, previous)
		}
		ports[key] = endpoint.Name
		switch endpoint.Scope {
		case ScopePlayer:
			playerCount++
			if playerCount > maxPlayerEndpoints {
				return fmt.Errorf("a definition may declare at most %d player endpoints", maxPlayerEndpoints)
			}
		case ScopeAdmin, ScopeInternal:
		default:
			return fmt.Errorf("endpoint %q has unsupported scope %q", endpoint.Name, endpoint.Scope)
		}
		names[endpoint.Name] = endpoint
	}
	if playerCount == 0 {
		return errors.New("at least one player endpoint is required")
	}
	if readiness == "" {
		if readinessMode != "" {
			return errors.New("readiness mode requires a readiness endpoint")
		}
		return nil
	}
	if readiness != "" {
		endpoint, exists := names[readiness]
		if !exists {
			return fmt.Errorf("readiness endpoint %q is not defined", readiness)
		}
		if endpoint.Protocol != ProtocolTCP {
			return fmt.Errorf("readiness endpoint %q must use TCP", readiness)
		}
		switch readinessMode {
		case ReadinessTCP:
			if endpoint.Scope != ScopePlayer {
				return fmt.Errorf("readiness endpoint %q must be player-scoped so administrator and internal ports cannot appear in probe Events", readiness)
			}
		case ReadinessPrivateExec:
			if endpoint.Scope == ScopePlayer {
				return fmt.Errorf("private-exec readiness endpoint %q must be administrator or internal scoped", readiness)
			}
		case "":
			return fmt.Errorf("readiness endpoint %q requires an explicit readiness mode", readiness)
		default:
			return fmt.Errorf("unsupported readiness mode %q", readinessMode)
		}
	}
	return nil
}

func validatePersistentPaths(paths []PersistentPath, recovery bool) error {
	if len(paths) > maxPersistentPaths {
		return fmt.Errorf("a definition may declare at most %d persistent paths", maxPersistentPaths)
	}
	names := make(map[string]struct{}, len(paths))
	mounts := make([]string, 0, len(paths))
	for _, persistentPath := range paths {
		if !namePattern.MatchString(persistentPath.Name) {
			return fmt.Errorf("persistent path %q must have a lowercase DNS-label name", persistentPath.Name)
		}
		if persistentPath.Name == ConfigurationVolumeName {
			return fmt.Errorf("persistent path name %q is reserved by the platform", persistentPath.Name)
		}
		if _, exists := names[persistentPath.Name]; exists {
			return fmt.Errorf("persistent path name %q is duplicated", persistentPath.Name)
		}
		if !strings.HasPrefix(persistentPath.MountPath, "/") || path.Clean(persistentPath.MountPath) != persistentPath.MountPath || persistentPath.MountPath == "/" {
			return fmt.Errorf("persistent path %q must be a clean absolute non-root path", persistentPath.Name)
		}
		if recovery && utf8.RuneCountInString(persistentPath.MountPath) > maxRecoveryMountPathLength {
			return fmt.Errorf("persistent path %q mount path must not exceed %d characters for backup and restore", persistentPath.Name, maxRecoveryMountPathLength)
		}
		if pathsOverlap(platformMountRoot, persistentPath.MountPath) {
			return fmt.Errorf("persistent path %q overlaps the reserved platform mount root %q", persistentPath.Name, platformMountRoot)
		}
		for _, mount := range mounts {
			if pathsOverlap(mount, persistentPath.MountPath) {
				return fmt.Errorf("persistent mount %q overlaps %q", persistentPath.MountPath, mount)
			}
		}
		names[persistentPath.Name] = struct{}{}
		mounts = append(mounts, persistentPath.MountPath)
	}
	return nil
}

func validateRuntimeScratch(scratch RuntimeScratch, persistentPaths []PersistentPath) error {
	if scratch.SizeBytes <= 0 {
		return errors.New("runtime scratch requires a positive size limit")
	}
	mount := scratch.MountPath
	if !path.IsAbs(mount) || path.Clean(mount) != mount || mount == "/" || strings.ContainsRune(mount, 0) {
		return errors.New("runtime scratch requires a clean absolute non-root mount path")
	}
	if pathsOverlap(mount, platformMountRoot) {
		return fmt.Errorf("runtime scratch overlaps the reserved platform mount root %q", platformMountRoot)
	}
	for _, persistent := range persistentPaths {
		if persistent.Name == RuntimeScratchVolumeName {
			return fmt.Errorf("persistent path name %q is reserved for runtime scratch", persistent.Name)
		}
		if pathsOverlap(mount, persistent.MountPath) {
			return fmt.Errorf("runtime scratch overlaps persistent mount %q", persistent.MountPath)
		}
	}
	return nil
}

func pathsOverlap(left, right string) bool {
	return left == right || strings.HasPrefix(left, right+"/") || strings.HasPrefix(right, left+"/")
}

func compileSettingsSchema(schema []byte) (*jsonschema.Schema, error) {
	if len(schema) > 64*1024 {
		return nil, errors.New("settings schema exceeds the 64 KiB limit")
	}
	if len(schema) == 0 {
		return nil, errors.New("settings schema is required")
	}
	// Keep the same decoding constraints as OpenAPI generation.
	var document any
	if err := json.Unmarshal(schema, &document); err != nil {
		return nil, fmt.Errorf("settings schema must be valid JSON: %w", err)
	}
	object, ok := document.(map[string]any)
	if !ok {
		return nil, errors.New("settings schema must be a JSON object")
	}
	if object["type"] != "object" {
		return nil, errors.New("settings schema must describe an object")
	}
	if err := rejectSchemaReferences(document); err != nil {
		return nil, err
	}

	// Preserve numeric precision for the compiler.
	schemaDocument, err := jsonschema.UnmarshalJSON(bytes.NewReader(schema))
	if err != nil {
		return nil, fmt.Errorf("decode settings schema: %w", err)
	}
	const resource = "arcadectl://adapter/settings.json"
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource(resource, schemaDocument); err != nil {
		return nil, fmt.Errorf("load settings schema: %w", err)
	}
	compiled, err := compiler.Compile(resource)
	if err != nil {
		return nil, fmt.Errorf("compile settings schema: %w", err)
	}
	return compiled, nil
}

func rejectSchemaReferences(value any) error {
	switch value := value.(type) {
	case map[string]any:
		for key, child := range value {
			switch key {
			case "$ref", "$dynamicRef", "$id", "$schema":
				return fmt.Errorf("settings schema keyword %q is not allowed", key)
			}
			if err := rejectSchemaReferences(child); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range value {
			if err := rejectSchemaReferences(child); err != nil {
				return err
			}
		}
	}
	return nil
}

// ResolvedImage joins an adapter repository with a registry-resolved digest.
// Workloads never launch a mutable tag through this boundary.
func ResolvedImage(repository, digest string) (string, error) {
	if err := validateRepository(repository); err != nil {
		return "", err
	}
	if !digestPattern.MatchString(digest) {
		return "", errors.New("image digest must be a lowercase sha256 digest")
	}
	return repository + "@" + digest, nil
}
