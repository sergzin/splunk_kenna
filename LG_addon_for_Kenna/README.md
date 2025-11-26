# LG_addon_for_Kenna

# Steps to build addon

1. Init the addon using ucc-gen
```bash
ucc-gen init --addon-name "LG_addon_for_Kenna" --addon-display-name "LG addon for Kenna audit logs" \
--addon-input-name audit_log --add-license "MIT License" --include-author "Sergey Zinovyev"  --overwrite
```
2. setup config and input options in [globalConfig.json](globalConfig.json)
