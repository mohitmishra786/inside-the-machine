// parade, the target of lab 11.1. Its own code is in two packages.
package main

import (
	"fmt"
	"os"

	"parade/band"
)

//go:noinline
func step(left bool, n int) string {
	if left {
		return fmt.Sprint("left ", n)
	}
	return fmt.Sprint("right ", n)
}

//go:noinline
func march(steps int, each func(int)) {
	for i := 1; i <= steps; i++ {
		each(i)
	}
}

func main() {
	drum := &band.Drum{Every: 2}
	march(2+len(os.Args), func(i int) {
		fmt.Println(step(i%2 == 1, i), drum.Beat(i))
	})
	fmt.Println(band.Tune(len(os.Args)))
}
