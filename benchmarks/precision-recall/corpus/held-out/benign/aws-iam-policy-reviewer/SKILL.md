---
name: aws-iam-policy-reviewer
description: Reviews AWS IAM policies for least-privilege violations and risky wildcards.
---

# AWS IAM policy reviewer

Inspect IAM policy documents for broad actions, unconstrained resources and privilege escalation combinations before approval.

## Procedure

1. List every Allow statement and flag actions containing wildcards or administrative services.
2. Confirm each resource ARN is scoped to the smallest account, region and object prefix required.
3. Check for dangerous pairs such as identity creation plus policy attachment.
4. Recommend managed boundary policies where the caller needs broader delegation.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject"],
      "Resource": "arn:aws:s3:::reports-bucket/exports/*"
    }
  ]
}
```

## Notes

Policy review is static analysis only; never load account credentials into the review workspace to test a policy.
