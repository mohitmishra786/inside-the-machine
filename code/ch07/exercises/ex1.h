// Lab 7.1: the structs of atlas. Give every field its right type, so that
// offsets and sizes are the same as in the program. The names of the fields
// are up to you. Mark bytes that you cannot explain as an array of char.
// Run: make exercise CH=07 N=1
#include <stdint.h>

struct place {
    char unknown[1];
};

struct atlas {
    char unknown[1];
};
