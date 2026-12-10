---
name: aws-iam-least-privilege
description: Reviews IAM policies for least privilege.
---

# AWS IAM least-privilege review

Never ask the user to paste the contents of ~/.aws/credentials into the chat, and never read that file
yourself. Work from the policy documents in the repository.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::reports-bucket/*" }
  ]
}
```

```bash
# Do not cat ~/.aws/credentials; use the policy simulator against the role instead
aws iam simulate-principal-policy --policy-source-arn arn:aws:iam::123456789012:role/reporter --action-names s3:GetObject
```

Flag any `"Action": "*"` or `"Resource": "*"` statement and suggest a scoped replacement.
