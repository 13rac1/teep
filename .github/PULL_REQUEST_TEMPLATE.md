## Problem

<!-- State what is wrong or missing, and who it affects. Cite a file and line, an issue, or a dated source. -->

## Change

<!-- State what this pull request changes, in a list of parallel items. -->

## Effect

<!-- State what a user sees after the change, and what does not change. -->

## To verify

<!-- Give the commands that show the change works, in a fenced block, and what each must print. -->

## Point of discussion

<!-- Only for a design question that the reviewer must decide. Delete this section if there is none. -->

## Checklist

- [ ] I added unit tests for new code and regression tests for fixed bugs.
- [ ] `make check` passes.
- [ ] For a major feature: `make integration` and `make reports` pass.
- [ ] I updated the documentation that this change affects.
- [ ] For a changed document in `docs/attestation_gaps/` or `docs/providers/`: I checked each statement about teep in the code, and each statement about a provider at the commit or capture that the document cites.
- [ ] I signed the [Contributor License Agreement](https://github.com/13rac1/teep/blob/cla-v1/CLA/INDIVIDUAL.md), or I will sign it in a comment on this pull request.
