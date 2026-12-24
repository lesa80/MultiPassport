package vpn

import (
	"strings"
	"testing"
)

func TestDesktopExec(t *testing.T) {
	base := "[Desktop Entry]\nType=Application\nCategories=Network;Utility;\nExec="
	for _, v := range []string{"sh -c evil", "/usr/bin/x --flag", "../bin/client", "client;exec", "/opt/../tmp/x", "client %f", "app\nExec=second", "client $URL", "env X=y client"} {
		if desktopExec(base+v) != "" {
			t.Fatal(v)
		}
	}
	for _, v := range []string{"Client", "/opt/demo/bin/Client %u"} {
		if got := desktopExec(base + v + "\n[Desktop Action settings]\nExec=other"); got != strings.Fields(v)[0] {
			t.Fatal(v, got)
		}
	}
	if desktopExec(strings.Replace(base+"app", "Network", "Other", 1)) != "" {
		t.Fatal("wrong category")
	}
}

func TestLocalService(t *testing.T) {
	good := "{ path=/opt/Demo/bin/helper ; argv[]=/opt/Demo/bin/helper ; }"
	if localBin(good) != "/opt/Demo/bin" {
		t.Fatal("no local bin")
	}
	for _, v := range []string{good + good, "/opt/Demo/bin/helper", strings.Replace(good, "/opt/", "/usr/", 1), strings.Replace(good, "Demo", "..", 1)} {
		if localBin(v) != "" {
			t.Fatal(v)
		}
	}
	for _, u := range []string{"../some.service", "bad/name.service", "--root.service", "abc.socket"} {
		if _, err := installed(u); err == nil {
			t.Fatal(u)
		}
	}
	if trusted("/tmp/unknown", true) {
		t.Fatal("unsafe")
	}
}
