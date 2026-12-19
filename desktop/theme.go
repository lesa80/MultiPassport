package main

import (
	_ "embed"
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
)

//go:generate go run ./cmd/icons
//go:embed client.png
var mark []byte

type palette struct{ fyne.Theme }

func (p palette) Color(n fyne.ThemeColorName, v fyne.ThemeVariant) color.Color {
	dark := v == theme.VariantDark
	choose := func(day, night color.NRGBA) color.Color {
		if dark {
			return night
		}
		return day
	}
	switch n {
	case theme.ColorNameBackground:
		return choose(color.NRGBA{245, 248, 253, 255}, color.NRGBA{25, 33, 46, 255})
	case theme.ColorNameForeground:
		return choose(color.NRGBA{23, 36, 56, 255}, color.NRGBA{237, 243, 255, 255})
	case theme.ColorNameSeparator, theme.ColorNameInputBorder:
		return choose(color.NRGBA{204, 216, 233, 255}, color.NRGBA{87, 102, 129, 255})
	case theme.ColorNameButton, theme.ColorNameInputBackground, theme.ColorNameOverlayBackground, theme.ColorNameMenuBackground:
		return choose(color.NRGBA{255, 255, 255, 255}, color.NRGBA{42, 54, 73, 255})
	case theme.ColorNamePrimary:
		return color.NRGBA{29, 100, 215, 255}
	case theme.ColorNameForegroundOnPrimary:
		return color.White
	case theme.ColorNameDisabled, theme.ColorNamePlaceHolder:
		return choose(color.NRGBA{102, 118, 141, 255}, color.NRGBA{170, 188, 212, 255})
	}
	return p.Theme.Color(n, v)
}
func (p palette) Size(n fyne.ThemeSizeName) float32 {
	if n == theme.SizeNameInputRadius {
		return 8
	}
	if n == theme.SizeNamePadding {
		return 6
	}
	return p.Theme.Size(n)
}
func appearance(a fyne.App) {
	a.Settings().SetTheme(palette{theme.DefaultTheme()})
	a.SetIcon(fyne.NewStaticResource("client.png", mark))
}
