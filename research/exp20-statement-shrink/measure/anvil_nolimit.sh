#!/bin/bash
# anvil wrapper for measuring verifiers above Monad's 128 KiB code limit: drops the 30M
# transaction gas cap (needed only for the oversized deployment) and the code-size limit.
args=()
for a in "$@"; do [ "$a" = "--enable-tx-gas-limit" ] || args+=("$a"); done
exec /work/foundry/anvil "${args[@]}" --disable-code-size-limit --gas-limit 1000000000
