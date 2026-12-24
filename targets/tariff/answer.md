# tariff: the answer

`fee` multiplies the units by one of four rates and divides by 10. Above 1,000
units it takes 3 cents off each further unit. On every seventh day it takes
off one seventh. `total` walks the list of readings and stores the price of
each one. `give_up` never returns, and it leaves through a function pointer.
