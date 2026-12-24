"""Lab 9.1: a parser for the files of fleet.

Make samples and look at them with the program:
  build/$(uname -m)-linux/fleet.make 1 build/1.flt
  build/$(uname -m)-linux/fleet.stripped build/1.flt

The checker makes 200 files. For each it compares the ships with the output
of the program, builds the file again, and changes the weight of one ship.
Run it with: make exercise CH=09 N=1
"""


def parse(data):
    """Return a dictionary. "ships" is a list of (name, tons, built, crew).

    Add whatever else build needs.
    """
    return {"ships": []}


def build(fleet):
    """The bytes of the file."""
    return b""
