package vpn

import "testing"

func TestPackagePaths(t *testing.T) {
	unit := "/usr/lib/systemd/system/demo.service"
	files := unit + "\n/usr/lib/demo/app\n"
	approved, err := packagePaths(files, unit)
	if err != nil || !approved["/usr/lib/demo/app"] || approved["/tmp/app"] {
		t.Fatal(approved, err)
	}
	for _, invalid := range []string{"/usr/lib/demo/app", files + "/lib/systemd/system/other.service"} {
		if _, err := packagePaths(invalid, unit); err == nil {
			t.Fatal(invalid)
		}
	}
}
