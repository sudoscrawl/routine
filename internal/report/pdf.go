package report

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"slices"
	"strings"
	"time"

	"codeberg.org/go-pdf/fpdf"

	"github.com/sudoscrawl/routine/internal/audit"
)

const (
	margin     = 20.0
	bottom     = 297 - margin // A4, in millimetres
	labelWidth = 20.0
	textWidth  = 210 - 2*margin - labelWidth
	lineHeight = 5.0
	minute     = "2 Jan 2006, 15:04 UTC"
)

// row is a label with text beside it.
type row struct{ label, text string }

// PDF lays out a verified report for people. Name comes from the reader's own
// list of machines.
func PDF(r Report, name string, key ed25519.PublicKey, verified time.Time) ([]byte, error) {
	doc := &document{Fpdf: fpdf.New("P", "mm", "A4", "")}
	checked := r.Time.UTC().Format(minute)
	doc.SetTitle("Security report: "+audit.Clean(name), true)
	doc.SetMargins(margin, margin, margin)
	doc.SetAutoPageBreak(true, margin)
	doc.AliasNbPages("")
	doc.SetFooterFunc(func() {
		doc.SetY(-15)
		doc.SetFont("Helvetica", "", 8)
		doc.SetTextColor(90, 90, 90)
		doc.CellFormat(130, 5, doc.fit(name, 80)+encode("  |  "+checked), "", 0, "L", false, 0, "")
		doc.CellFormat(0, 5, fmt.Sprintf("Page %d of {nb}", doc.PageNo()), "", 0, "R", false, 0, "")
	})
	doc.AddPage()

	doc.SetFont("Helvetica", "B", 18)
	doc.MultiCell(0, 9, encode("Security report: "+name), "", "L", false)
	doc.SetFont("Helvetica", "", 10)
	doc.MultiCell(0, lineHeight, encode("Checked "+checked+" with "+r.Benchmark.String()), "", "L", false)
	doc.Ln(4)
	doc.SetFont("Helvetica", "B", 12)
	doc.MultiCell(0, 6, encode(fmt.Sprintf("%d passed, %d failed, %d couldn't check", r.Summary.Passed, r.Summary.Failed, r.Summary.Unknown)), "", "L", false)

	var failed, unknown, passed [][]row
	var areas []string
	byArea := map[string][]row{}
	for _, c := range r.Checks {
		switch c.Status {
		case audit.Pass.String():
			if byArea[c.Area] == nil {
				areas = append(areas, c.Area)
			}
			byArea[c.Area] = append(byArea[c.Area], row{areaName(c.Area), c.Title})
		case audit.Fail.String():
			failed = append(failed, []row{{"Goal", c.Title}, {"Found", c.Detail}, {"Why", c.Why}, {"Fix", c.Fix}})
		default:
			unknown = append(unknown, []row{{"Goal", c.Title}, {"Reason", c.Detail}})
		}
	}
	for _, area := range areas {
		rows := byArea[area]
		for i := range rows[1:] {
			rows[i+1].label = " " // show each area once
		}
		passed = append(passed, rows)
	}
	doc.section("Failed", failed)
	doc.section("Couldn't check", unknown)
	doc.section("Passed", passed)
	doc.section("Source", [][]row{{
		{" ", "Made from a signed report that was genuine when verified on " + verified.UTC().Format(minute) +
			". The signed JSON is the official record. This PDF is not signed."},
		{"Key", Fingerprint(key)},
	}})

	var out bytes.Buffer
	err := doc.Output(&out)
	return out.Bytes(), err
}

type document struct{ *fpdf.Fpdf }

const headingHeight = 14.0

func (d *document) section(title string, blocks [][]row) {
	for i, rows := range blocks {
		needed := d.height(rows)
		if i == 0 {
			needed += headingHeight
		}
		if d.GetY()+needed > bottom && needed <= bottom-margin {
			d.AddPage()
		}
		if i == 0 {
			d.Ln(6)
			d.SetTextColor(0, 0, 0)
			d.SetFont("Helvetica", "B", 13)
			d.CellFormat(0, 7, encode(title), "B", 1, "L", false, 0, "")
			d.Ln(1)
		}
		for _, r := range rows {
			d.style(r)
			if d.GetY()+lineHeight > bottom {
				d.AddPage() // before the label, so it stays beside its text
			}
			d.SetTextColor(90, 90, 90)
			d.CellFormat(labelWidth, lineHeight, d.fit(r.label, labelWidth), "", 0, "L", false, 0, "")
			d.SetTextColor(0, 0, 0)
			d.SetLeftMargin(margin + labelWidth) // lines after a page break keep the indent
			d.MultiCell(textWidth, lineHeight, encode(r.text), "", "L", false)
			d.SetLeftMargin(margin)
			d.SetX(margin)
		}
		d.Ln(3)
	}
}

func (d *document) height(rows []row) float64 {
	total := 0.0
	for _, r := range rows {
		d.style(r)
		total += lineHeight * float64(max(1, len(d.SplitLines([]byte(encode(r.text)), textWidth))))
	}
	return total
}

func (d *document) style(r row) {
	d.SetTextColor(0, 0, 0)
	if r.label == "Goal" {
		d.SetFont("Helvetica", "B", 10)
	} else {
		d.SetFont("Helvetica", "", 10)
	}
}

// fit shortens names that would run into the text beside them.
func (d *document) fit(s string, width float64) string {
	text := encode(s)
	if d.GetStringWidth(text) <= width-2 {
		return text
	}
	for text != "" && d.GetStringWidth(text+"...") > width-2 {
		text = text[:len(text)-1]
	}
	return text + "..."
}

func areaName(area string) string {
	if area == "usb" {
		return "USB"
	}
	if area == "" {
		return " "
	}
	first := []rune(area)[:1]
	return strings.ToUpper(string(first)) + strings.TrimPrefix(area, string(first))
}

// The characters Windows-1252 keeps at 0x80 to 0x9F, in order.
var windows1252 = []rune("€\u0081‚ƒ„…†‡ˆ‰Š‹Œ\u008dŽ\u008f\u0090‘’“”•–—˜™š›œ\u009džŸ")

// encode writes text in the byte form the PDF's built-in fonts use.
func encode(s string) string {
	var out strings.Builder
	for _, r := range audit.Clean(s) {
		if r < 0x80 || r >= 0xA0 && r <= 0xFF {
			out.WriteByte(byte(r))
		} else if i := slices.Index(windows1252, r); i >= 0 {
			out.WriteByte(byte(0x80 + i))
		} else {
			out.WriteByte('?')
		}
	}
	return out.String()
}
