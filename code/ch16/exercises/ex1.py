"""Lab 16.1: read the configuration of keeper.

read gets the bytes of a file such as keeper.cfg. It returns a dictionary
with the numbers port, wait and rounds, the text station, and sensors, a
list of texts. It returns None for a file that keeper refuses.

Check it with: make exercise CH=16 N=1
"""


def read(data):
    if data[:4] != b"KPR2":
        return None
    return {"port": 0, "wait": 0, "rounds": 0, "station": "", "sensors": []}
