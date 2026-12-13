package main

import (
	"fmt"

	"github.com/applied-chaos/lanroam/internal/version"
)

func main() {
	fmt.Println(version.String("bridge"))
}
