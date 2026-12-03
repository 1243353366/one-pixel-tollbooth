# Process, EDR, and exit-path map

**Documentation only.** This map records what an operator could document from
systems they own or are explicitly authorized to administer. It does not collect
telemetry, query an EDR, enumerate processes, run commands, scan networks, alter
settings, or install agents. No implementation or new signal collection is added
by this document.

## Boundary: whose process tree?

| Subject | What this project can know without touching it | What is out of scope |
|---|---|---|
| A client connecting to this server | The HTTP request, declared headers, requested paths, timing, and whether the connection completed or was dropped | The client’s process tree, command line, local EDR events, host identity, or reason a process exited |
| The operator’s own host | Only what the operator already has permission to review in local OS or EDR documentation and existing records | Automatically collecting, exporting, or changing endpoint telemetry as part of this project |
| A third-party system | Nothing beyond the requests it chooses to send to this server | Probing, remote process discovery, EDR inspection, or mapping its network exits |

A child process is visible to an observer only where an authorized endpoint
sensor or local operating-system record already reports process lineage. A request
or network connection does not reveal which process created it, what its parent
was, or what else ran on that machine. Do not turn a server-side observation into
a claim about a visitor’s process tree.

## Operator-owned process lineage

For an authorized, operator-owned environment, document the existing process
lineage source rather than collecting new data:

- **Source and scope:** host or service owner, operating system, and the already
  approved local record or EDR view that contains process-start events.
- **Fields available:** event time, process and parent identifiers, image or
  executable name, signer where already recorded, and exit status where already
  recorded. Do not copy command-line arguments by default; they can contain
  credentials or personal data.
- **Coverage and gaps:** whether process-start and process-end events are enabled,
  retention period, known blind spots, clock quality, and whether identifiers can
  be joined reliably. Mark unknown fields as unknown; do not infer them.
- **Handling:** owner, permitted readers, purpose, retention/deletion rule, and
  the approved process for any later review. Keep any existing records in their
  established system; this repo is not a telemetry sink.

This is a documentation template, not instructions to enable collection or
change an endpoint policy. Any change to monitoring requires the system owner’s
authorization and the organization’s normal privacy and change-control review.

## EDR map

Record the defensive control plane at a high level, using configuration or
inventory information already available to the authorized operator. Do not query
or modify the product as part of this project.

| Item to document | Record |
|---|---|
| Product and ownership | Product name/version if already known; responsible team and approved scope |
| Existing telemetry | Event categories already enabled (for example process start/end, detections, and network events); explicitly note categories not collected or unknown |
| Visibility | Which managed hosts are in scope, known coverage gaps, and last inventory date if already documented |
| Retention and access | Existing retention period, roles allowed to view records, and approved export path (if any) |
| Response boundary | Whether the control is monitor-only or has response actions configured; document existing behavior without invoking it |
| Evidence limits | Sensor health, missing events, clock skew, and other reasons absence of an event is not proof that activity did not occur |

Do not treat an EDR alert as attribution to a person. Endpoint detections are
leads with coverage and data-quality limits, just like request-side signals.

## Exit paths: distinguish three different endings

“Exit” is ambiguous. Keep these records separate and label the observer and
source:

1. **Process exit (operator-owned endpoint):** an existing process-end event,
   including status or signal only when the authorized local source records it.
   Do not infer a process exit from a closed HTTP connection.
2. **Service or workflow exit (operator-owned environment):** documented service
   stop/restart, job completion, or approved response workflow. This map does not
   trigger, simulate, or change any action.
3. **Connection exit (this server):** a request completed, the peer disconnected,
   a write failed, or a connection reset, as visible to this endpoint. This says
   how the connection ended; it does not identify a remote process, explain why
   it ended, or show where the client went next.

For each documented exit signal, note source, timestamp basis, meaning, confidence,
retention, and what it cannot establish. Do not combine endpoint process exits
with server connection outcomes into one “client exit” finding.

## Safe workflow

1. Define the authorized assets and the question before reviewing any existing
   documentation.
2. Read approved inventory and policy descriptions; do not run discovery,
   scans, endpoint commands, EDR queries, or exports for this project.
3. Record provenance, coverage, uncertainty, ownership, and retention alongside
   each signal.
4. Keep host telemetry local to its approved system. This repository receives no
   process, EDR, or endpoint-exit data.
5. If the owner later authorizes operational monitoring, design that as a separate
   change with explicit consent, access controls, data minimization, and review.

The guiding questions are: **Who knows what? Who pays for what? Who bears the
cost? Who controls the frame?** A map should make the limits visible, not quietly
expand the collection.
