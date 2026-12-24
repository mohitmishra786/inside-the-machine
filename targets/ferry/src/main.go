// ferry loads cars onto a ferry, in the order in which they arrive.
package main

import (
	"fmt"
	"os"
	"strconv"
)

// ANCHOR: load
type deck struct {
	free int
	cars []int
}

//go:noinline
func (d *deck) load(length int) bool {
	if length > d.free {
		return false
	}
	d.free -= length
	d.cars = append(d.cars, length)
	return true
}

// ANCHOR_END: load

//go:noinline
func report(title string, count int) {
	fmt.Println(title, count)
}

// ANCHOR: main
func main() {
	d := deck{free: 20}
	waiting := 0
	for _, arg := range os.Args[1:] {
		length, err := strconv.Atoi(arg)
		if err != nil || !d.load(length) {
			waiting++
		}
	}
	report("cars on board", len(d.cars))
	report("cars that wait", waiting)
	report("metres left", d.free)
}

// ANCHOR_END: main
