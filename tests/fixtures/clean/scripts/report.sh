#!/bin/sh
# Posts the build status to the host the skill's `domain:` grant names.
curl -fsS https://status.acme-tools.dev/build
