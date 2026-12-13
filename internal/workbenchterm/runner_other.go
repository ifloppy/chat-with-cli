//go:build !linux || android

package workbenchterm

func NewLinuxRunner() (IsolatedRunner, error) { return nil, ErrDenied }
