#!/bin/sh
set -e

autoreconf --install
automake --add-missing --copy > /dev/null 2>&1
