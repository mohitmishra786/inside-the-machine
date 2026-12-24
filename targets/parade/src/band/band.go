// Package band has the instruments of parade.
package band

// Drum sounds at every second or third step.
type Drum struct {
	Every int
	Count int
}

// Beat says how the drum sounds at a step.
//
//go:noinline
func (d *Drum) Beat(step int) string {
	if step%d.Every != 0 {
		return "."
	}
	d.Count++
	return "boom"
}

// Tune names the tune for a number of people.
//
//go:noinline
func Tune(people int) string {
	if people > 3 {
		return "a loud march"
	}
	return "a quiet march"
}
