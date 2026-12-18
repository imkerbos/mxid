-- Value an app role contributes to a SAML assertion's role attribute, in place
-- of its code. Some SPs need a structured value the code cannot hold: AWS IAM
-- federation reads "<role ARN>,<provider ARN>", which exceeds the 64-character
-- code and contains characters a code should not. NULL = emit the code.
ALTER TABLE mxid_app_role ADD COLUMN IF NOT EXISTS saml_value VARCHAR(1024);
