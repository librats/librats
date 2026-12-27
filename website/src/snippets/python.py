import sys
from librats_py import RatsNode

# Only nodes with the same protocol string can connect to each other.
node = RatsNode(protocol="my-chat/1.0", data_dir="./state")

node.enable_mdns()   # find peers on the local network
node.enable_dht()    # and across the internet
node.enable_json()   # messages are plain dicts

def on_say(peer_id, msg):
    # Anything can arrive from a peer, so check it before using it.
    if isinstance(msg, dict) and isinstance(msg.get("text"), str):
        print(peer_id[:8], msg["text"])

node.on_peer_connected(lambda peer_id: print("connected", peer_id[:8]))
node.on_json("say", on_say)

with node:   # destroys the node when the block ends
    node.start()
    print("listening on port", node.listen_port)
    for line in sys.stdin:
        node.broadcast_json("say", {"text": line.strip()})
