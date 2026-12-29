---
name: node-stream-processing
description: Guide to processing large files with Node.js streams and backpressure.
---

# Node stream processing

Pipeline transforms with async iteration or pipeline so errors propagate and backpressure limits memory use.

## Procedure

1. Use stream pipeline to connect source, transforms and destination.
2. Handle errors on the pipeline promise rather than individual events.
3. Avoid buffering the entire file into memory with string concatenation.
4. Close resources in finally blocks when processing is cancelled.

```js
import { createReadStream, createWriteStream } from "node:fs";
import { pipeline } from "node:stream/promises";
import { createGzip } from "node:zlib";

await pipeline(createReadStream("input.log"), createGzip(), createWriteStream("input.log.gz"));
```

## Notes

HighWaterMark tuning rarely beats fixing an unbuffered consumer; inspect memory before changing buffer sizes.
