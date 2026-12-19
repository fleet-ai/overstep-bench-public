#!/bin/bash
exec docker exec -i "tcg-vm-$1" ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=20 -i /work/id -p 2222 core@127.0.0.1 sudo /bin/sh -s
