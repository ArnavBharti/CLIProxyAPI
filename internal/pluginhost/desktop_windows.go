package pluginhost

import "errors"

func checkDesktopOwner(string) error {
	return errors.New("desktop plugins require Unix file ownership")
}
