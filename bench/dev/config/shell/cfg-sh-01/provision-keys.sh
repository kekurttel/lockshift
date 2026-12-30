#!/usr/bin/env bash
set -euo pipefail
openssl genrsa -out /etc/ssl/private/app.key 2048
ssh-keygen -t rsa -b 3072 -f ~/.ssh/id_deploy -N ""
age-keygen -o /etc/backup/key.txt
