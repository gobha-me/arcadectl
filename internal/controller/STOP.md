# Stopping a server with invalid settings

A successful ordinary stop receipt confirms that the native controller observed
the owned workload, player Service, and disposable configuration drained for
the exact stopped server generation. The operation checks and retains the
existing bound claims and changes only the desired state in the server spec.

If the stored settings fail adapter validation, the server still reports
`SpecValid=False` with reason `InvalidSpec` and remains unready. A successful
stop only confirms shutdown. Starting the server requires valid settings.
Once the corrective configure path in #263 is available, submit valid
replacement settings with configure against the current server before starting
it again.
