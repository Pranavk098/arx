---
name: pulumi-stack-notes
description: Explains Pulumi stack configuration and preview workflow.
---

# Pulumi stack notes

Keep stack configuration typed, preview changes before updates and never bake secrets into source control.

## Workflow

1. Define configuration keys in code with explicit types and defaults.
2. Store environment-specific values in stack config files per environment.
3. Run pulumi preview and review replacement operations carefully.
4. Export stack outputs only when downstream consumers need them.

```ts
import * as pulumi from "@pulumi/pulumi";
import * as aws from "@pulumi/aws";

const cfg = new pulumi.Config();
const bucketName = cfg.require("bucketName");

new aws.s3.Bucket("logs", {
  bucket: bucketName,
  forceDestroy: false,
});
```

## Notes

Preview output that shows delete and replace on stateful resources should be reviewed with the service owner before approval.
