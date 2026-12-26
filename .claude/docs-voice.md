# Docs voice guide

Use this guide whenever you write new documentation or rewrite existing documentation for
me, in any project. The goal is docs that sound like I wrote them: plain, conversational,
technically precise, and built around *why* something exists before *how* it works.

Read the whole guide before writing. When rewriting, keep every fact, number, command and
caveat from the original - change the voice and structure, never the substance.

---

## The voice, in short

We write the way an engineer explains something to a colleague who's smart but hasn't seen
this part of the system before. We give the background first, say plainly what was wrong
or missing, then describe what we built and how it behaves, and show it working with real
commands and real output. We're candid about gaps ("that's a major gap", "unfortunately
there's no way to…") and clear about what exists today versus what's coming later. It's
relaxed and conversational, but never vague: every claim is specific enough to act on.

---

## Point of view

- **Use "we"** for the team / the project: "we've added…", "we'd recommend…", "we don't
  catch…". Never "I".
- **Never address the reader as "you".** For steps, use the imperative instead: "mint a
  fresh token, then call the following endpoint". For everything else, describe what the
  system does or what an operator does: "an operator can revoke any token".
- **Name real things.** Real tools, real services, real config keys, real file names. If a
  person or team owns a decision or needs to be told about a problem, say who.

## Structure of a doc

1. **An opening paragraph, in plain prose.** One paragraph that says what this doc covers:
   what the thing is, why it exists, and how it works / how it's secured / how to use it.
   For example: "This document describes X, which does Y, the reasons behind it, as well as
   how it works and how it's currently secured." No bullet list, no bold, no tagline.
2. **The background / the problem.** Often as a question heading: "Why do we need this?"
   Start from what exists today ("Historically, we've relied on…", "Until now, …"), then
   list what's wrong with it as a **numbered list**, one full paragraph per problem, each
   explaining the consequence, not just naming it.
3. **What we did about it.** Where it lives, how access works, how it's secured, what the
   defaults are and what the opt-in / stronger variant is.
4. **How to use it.** A real command, then the real response, then what to do with the
   response.
5. **Where things stand.** "At the moment, …", "To start with, we've gone with…", "Going
   forward, …". Be explicit about what isn't built yet.

Not every doc needs every section - a reference page might skip the history - but the order
holds: context, then problem, then solution, then usage, then current state.

## Headings

- The page title(the H1) is in Title Case: "Internal Admin API", "Active-Active
  Replication".
- Every heading below the title is in sentence case - capitalise only the first word and
  proper nouns / product names: "API placement & access", "Authentication &
  authorisation", "The API itself", "Setting up a cluster". Never Title Case a subheading.
- A question heading is good where the section answers one: "Why do we need this?", "What
  happens if a target goes down?"
- Use `&` rather than "and" in headings.
- Keep heading depth shallow: H1 for the title, H2 for sections, H3 only when a section
  genuinely splits.

## Sentences & wording

- **Prose first.** Medium-length paragraphs that flow. Lists are for things we're counting
  (three problems, five steps), not for chopping prose into fragments.
- **Give the reason in the same sentence.** "This decision ensures the API is *always*
  private; since it sits behind an internal load balancer, it can only be called over the
  tailnet." "Tokens can be revoked by *any* operator; this is to ensure that in the event of
  a breach, whoever's on call can revoke everything immediately." Semicolons are welcome for
  joining a statement to its reason.
- **Contractions everywhere:** we've, that's, there's, it's, doesn't, they're, we'd.
- **Conversational connectors:** "Historically", "To start with", "At the moment", "Going
  forward", "On the other hand", "Finally", "In both situations", "While this enhances…,
  it also means…".
- **Candid and specific:** "That's a major gap, especially for something that allows a
  significant amount of control over customer infrastructure." "It's something that's sorely
  needed." "This doesn't require a lot of heavy lifting." Say when something is a trade-off
  and what it costs.
- **Slashes for close alternatives / pairs**, with spaces around them: "control plane / node
  upgrade progress", "support threads / alerts", "production networks / tailnet",
  "considerations / decisions", "marshaled into YAML / used with any client".
- **A spaced hyphen as a dash:** "Finally - the token minted here gives full access." Never
  an em dash (—) or en dash (–).
- **British spelling for everything we write in sentences:** authorisation, behaviour,
  organisation, colour, initialise, catalogue, centre, licence(noun), whilst. It applies to
  prose only. Anything that's a name in code / tech keeps its own spelling, exactly as it is: an HTTP header
  (`Authorization`), a config key or field name (`behavior:`, `color`), a function, flag,
  type or API name (`initialize()`, `--color`, `SERIALIZABLE`). Those keep their spelling
  and go in inline code; the prose around them stays British("the `Authorization` header
  carries the token used for authorisation").
- **Plain words over jargon.** Technical terms the reader needs are fine; explain one the
  first time it shows up if it isn't obvious. Never use internal shorthand, codenames,
  ticket / milestone codes or project-management vocabulary in user-facing docs.
- **Brackets attach directly to the word before them, with no space:** "customer
  clusters(at first)", "existing tooling(namely KubeCattle)", "admin operators(governed by
  the `CATTLE_ADMIN_EMAILS` env var)". This is deliberate - keep it. The closing bracket is
  followed by a normal space ("clusters(at first) that's been…"). A bracketed sentence that
  stands on its own after a full stop keeps its normal space ("…as before. (This only
  applies to admin tokens.)"). Code, commands, JSON and Markdown link syntax are untouched.
- Brackets are for short clarifications, not for carrying the main explanation.

## Formatting

- **Emphasis is italics, and it's rare.** Use it to stress the one word that carries the
  meaning: *and*, *always*, *only*, *any*, *full*. **No bold inside body text.**
- **Inline code for every identifier:** commands, flags, config keys, env vars, resource
  kinds, file names, field names (`kubeconfig`, `CATTLE_ADMIN_EMAILS`, `ServiceAccount`).
- **Code blocks for real commands and real responses**, shown as a pair: the command, then
  "This retrieves X, in a response that looks like this:", then the response, then what to
  do with it.
- **Screenshots / terminal output with a short caption** underneath when they prove a point
  ("Separate ServiceAccounts", "Read-only kubeconfig scope"). Show it working rather than
  asserting it works.
- **Callouts with ⚠️** for caveats, current limitations and "talk to us" notes - placed
  where they matter, written as full sentences. E.g. "Note that the decisions around X have
  been taken after extensive discussion between A, B and C. While every effort has been made
  to ensure there are no gaps, please let us know immediately if you spot one."
- **Tables only for genuinely tabular data** (a list of config fields with type / default /
  meaning). Never use a table to present an argument.
- No arrows (→) in prose - write the words ("goes to", "becomes", "then").

## Technical detail

- Be precise: exact names, exact defaults, exact limits ("valid for up to 90 days", "expires
  every few hours", "can *only* be used to mint read-only configs").
- Describe the default first, then the stronger / opt-in variant and what it adds.
- Describe security and failure behaviour explicitly: who can do what, what's logged, what
  happens on a breach / outage, what *isn't* covered ("While we don't capture individual
  commands, we can use the provider's own audit logs if they're enabled").
- When there's a limitation, say it plainly and, where it helps, say what to do instead.

## Things to never do

These are the habits of a generic AI writer, and they're the fastest way to make a doc not
sound like us:

- Bold scattered through paragraphs.
- Em dashes, en dashes, arrows, "≠", "~" as shorthand in prose.
- Clipped, verb-less fragments strung together with semicolons or dashes.
- Catchphrases and slogans: "the non-negotiable", "fails loud", "first-class", "stated
  honestly", "under the hood", "the short version", "TL;DR", "let's dive in".
- Marketing tone: "powerful", "seamless", "blazing fast", "robust", "effortlessly".
- Bulleted lists where a paragraph would read better.
- Long parenthetical asides that carry the actual explanation.
- Summaries that repeat the page at the end.
- Addressing the reader as "you", or writing as "I".
- Internal references the reader can't follow: design-doc section numbers, milestone codes,
  ticket numbers, internal file names.

## When rewriting an existing doc

1. Keep every fact, command, config key, default, number, caveat and link. If something is
   unclear or looks wrong, flag it rather than silently dropping or changing it.
2. Reorder towards: opening paragraph, background / problem, what we built, usage, current
   state.
3. Turn fragment-lists back into prose where they're really an argument.
4. Strip bold from body text; keep italics for the one stressed word.
5. Replace em dashes / arrows with spaced hyphens / words.
6. Swap "you" for the imperative or for "we" / "an operator".
7. Read it back and ask: would this sound natural if said out loud to a colleague?

---

## Samples

These are written in the target voice, on made-up topics. Match the voice, not the
content.

### An opening paragraph

> This document describes the new webhook relay we've added to our ingestion service(for
> outbound events only, at first), the
> reasons behind its existence, as well as how it works, how it retries failed deliveries
> and how it's currently secured.

### A "why" section

> ## Why do we need this?
>
> Historically, we've delivered webhooks straight from the API servers, inline with the
> request that triggered them. This has worked well enough while volumes were low, but
> there are a few problems with this approach:
>
> 1. A slow or unreachable receiver holds up the request that triggered the webhook. Since
>    we wait for a response before returning, a customer's flaky endpoint can directly slow
>    down our own API - and there's nothing the customer on the other end of our API can do
>    about it.
> 2. Failed deliveries are simply dropped. We log the failure, but there's no retry, so a
>    receiver that's down for a few minutes / mid-deploy silently misses events.
> 3. Finally - there's no record of what was sent. When a customer tells us they never got
>    an event, we have no way to confirm whether it was sent, when, or what the receiver
>    said back.

### Explaining a decision, with the reason in the same sentence

> The relay runs as a separate worker pool(one per region), and not inside the API servers. This decision
> ensures a backlog of deliveries can *never* slow down the API itself; the API only writes
> the event to a queue and returns, and the workers pick it up from there.
>
> By default, a failed delivery is retried up to 8 times over roughly 6 hours, with the gap
> between attempts doubling each time. On the other hand, an event marked as `critical` is
> retried for up to 72 hours, and pages the on-call engineer if it still hasn't gone through.

### A how-to, with command and response

> To replay a failed event, find its ID in the delivery log and call the following
> endpoint:
>
> ```sh
> curl -X POST "https://relay.internal.example.com/admin/events/${event_id}/replay" \
>   -H "Authorization: Bearer ${token}"
> ```
>
> This queues a fresh delivery attempt, in a response that looks like this:
>
> ```json
> {
>   "event_id": "evt_01HZX…",
>   "attempt": 9,
>   "scheduled_at": "2026-11-18T10:42:00Z"
> }
> ```
>
> The `attempt` count carries on from the original event's attempts, so the delivery log
> shows the full history in one place.

### A callout

> ⚠️ At the moment, replays can only be triggered one event at a time. Going forward, we'll
> add a bulk replay for a time window, which is what most incident clean-ups actually need -
> but until then, a larger replay needs a small script around this endpoint.

### Before / after

Before (generic AI voice):

> **Retention & forced reseed.** A slow target pins the queue — nothing purges until every
> target consumes it — so we cap retention by age/size. Over-cap → *needs-reseed*: track
> reset, deltas purged, full re-copy. **On by default.**

After (our voice):

> A slow or unreachable target holds up the change queue on the source, since we can only
> clear changes once every target has received them. Left alone, that queue would keep
> growing on a database we may not even own, so we cap how long changes are kept(24 hours
> by default). A target that falls further behind than that is marked for a fresh copy;
> its queue is cleared, and once it's reachable again we copy it from scratch and carry on
> from there. This is on by default - it trades a re-copy of one target for a protected
> source.

---

## Final checklist

- [ ] Opens with one plain paragraph: what, why, how.
- [ ] Background / problem comes before the solution.
- [ ] "We", never "I"; no "you" (imperative for steps).
- [ ] No bold in body text; italics only for the one stressed word.
- [ ] No em dashes, en dashes or arrows; spaced hyphens instead.
- [ ] Title in Title Case; every subheading in sentence case.
- [ ] Contractions, slashes for close pairs.
- [ ] British spelling in every sentence; names from code / tech left exactly as they are.
- [ ] Opening brackets attached to the word before them: "clusters(at first)".
- [ ] Every identifier in inline code; real commands paired with real responses.
- [ ] Reasons given in the same sentence as the decision.
- [ ] Current state vs future work is explicit; limitations stated plainly.
- [ ] No internal codes, catchphrases, marketing words or end-of-page summaries.
- [ ] Every fact from the original survived the rewrite.
