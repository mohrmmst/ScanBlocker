@C:\Users\Asus\.codex\RTK.md

# Project version rule

For each future user-requested change, advance the user-visible product version in this sequence: 1.2, 1.3, …, 1.9, 2.1, 2.2, and so on (after x.9 use (x+1).1). The first future change after the current 1.1.4 is 1.2. Do not advance the version merely for the current documentation and commit request.

Use three- or four-part numeric representations as needed by Windows Installer and .NET (for example 1.2.0 / 1.2.0.0), while displaying the requested two-part product version consistently in the application and package. Update the root and panel-specific version properties, panel version display, MSI version and output names, and installer build paths together. Verify the built and installed versions when installation is part of the request. Preserve user data and existing firewall rules.
