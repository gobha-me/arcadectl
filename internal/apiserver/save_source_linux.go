// Copyright 2026 gobha-me
// SPDX-License-Identifier: Apache-2.0

package apiserver

import (
	"context"
	"errors"
	"os"

	arcadev1 "github.com/gobha-me/arcadectl/api/v1alpha1"
	"github.com/gobha-me/arcadectl/internal/saveworker"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// SaveReadIdentity identifies the live server whose immutable save source is pinned.
type SaveReadIdentity struct {
	Namespace, Name, UID string
	Generation           int64
}

// PinnedSaveRead owns an immutable root and any backing lease until Release.
// Provenance, when present, resolves only against that exact immutable source.
type PinnedSaveRead struct {
	Identity   SaveReadIdentity
	Root       *os.Root
	Release    func() error
	Provenance func(context.Context, string) (saveworker.FrozenSaveSelection, error)
}

// SaveReadSource binds the existing list and download routes to the same
// trusted snapshot provider. Reader must read the current GameServer directly.
// Pin must bind to the exact identity and clean up its own failed acquisitions.
type SaveReadSource struct {
	Reader client.Reader
	Pin    func(context.Context, SaveReadIdentity) (PinnedSaveRead, error)
}

func (source SaveReadSource) List(ctx context.Context, namespace, name string) (SaveListSnapshot, error) {
	pinned, _, err := source.prepare(ctx, namespace, name, "")
	if err != nil {
		return SaveListSnapshot{}, err
	}
	return SaveListSnapshot{
		Root: pinned.Root, Release: pinned.Release,
		ServerUID: pinned.Identity.UID, ServerGeneration: pinned.Identity.Generation,
	}, nil
}

func (source SaveReadSource) Download(ctx context.Context, namespace, name, save string) (SaveDownloadSnapshot, error) {
	if !saveworker.ValidSaveName(save) {
		return SaveDownloadSnapshot{}, errors.New("invalid save name")
	}
	pinned, selection, err := source.prepare(ctx, namespace, name, save)
	if err != nil {
		return SaveDownloadSnapshot{}, err
	}
	return SaveDownloadSnapshot{
		Root: pinned.Root, Release: pinned.Release, Selection: selection,
		ServerUID: pinned.Identity.UID, ServerGeneration: pinned.Identity.Generation,
	}, nil
}

func (source SaveReadSource) prepare(ctx context.Context, namespace, name, save string) (_ PinnedSaveRead, _ saveworker.FrozenSaveSelection, err error) {
	var selection saveworker.FrozenSaveSelection
	if source.Reader == nil || source.Pin == nil || ctx == nil || namespace == "" || name == "" {
		return PinnedSaveRead{}, selection, errors.New("invalid save read source")
	}
	if err := ctx.Err(); err != nil {
		return PinnedSaveRead{}, selection, err
	}
	key := client.ObjectKey{Namespace: namespace, Name: name}
	expected, err := source.identity(ctx, key)
	if err != nil {
		return PinnedSaveRead{}, selection, err
	}
	pinned, err := source.Pin(ctx, expected)
	if err != nil {
		return PinnedSaveRead{}, selection, err
	}
	if pinned.Release == nil {
		err := errors.New("missing save snapshot release")
		if pinned.Root != nil {
			err = errors.Join(err, pinned.Root.Close())
		}
		return PinnedSaveRead{}, selection, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, pinned.Release())
		}
	}()
	if err := ctx.Err(); err != nil {
		return PinnedSaveRead{}, selection, err
	}
	if pinned.Root == nil || pinned.Identity != expected {
		return PinnedSaveRead{}, selection, errors.New("save snapshot identity mismatch")
	}
	if save != "" {
		if pinned.Provenance == nil {
			return PinnedSaveRead{}, selection, errors.New("missing save provenance source")
		}
		selection, err = pinned.Provenance(ctx, save)
		if err != nil {
			return PinnedSaveRead{}, selection, err
		}
		if selection.Name != save || !validReadProvenance(selection) {
			return PinnedSaveRead{}, selection, errors.New("invalid save provenance")
		}
	}
	current, err := source.identity(ctx, key)
	if err != nil {
		return PinnedSaveRead{}, selection, err
	}
	if err := ctx.Err(); err != nil {
		return PinnedSaveRead{}, selection, err
	}
	if current != expected {
		return PinnedSaveRead{}, selection, errors.New("server changed while preparing save snapshot")
	}
	return pinned, selection, nil
}

func (source SaveReadSource) identity(ctx context.Context, key client.ObjectKey) (SaveReadIdentity, error) {
	var server arcadev1.GameServer
	if err := source.Reader.Get(ctx, key, &server); err != nil {
		return SaveReadIdentity{}, err
	}
	if client.ObjectKeyFromObject(&server) != key || server.UID == "" || server.Generation < 1 || server.DeletionTimestamp != nil {
		return SaveReadIdentity{}, errors.New("current save server identity unavailable")
	}
	return SaveReadIdentity{Namespace: server.Namespace, Name: server.Name, UID: string(server.UID), Generation: server.Generation}, nil
}

func validReadProvenance(selection saveworker.FrozenSaveSelection) bool {
	switch selection.Origin {
	case saveworker.PreexistingSaveOrigin:
		return selection.UploadOperation == "" && selection.Completion == nil
	case saveworker.ManagedSaveOrigin:
		return selection.UploadOperation != "" && selection.Completion != nil && selection.Completion.SaveName == selection.Name
	default:
		return false
	}
}
