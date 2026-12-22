# Diff

Have a design drawn, or a drawn one changed, and bring it to the user. The Design Architect draws it, in a context of its own ([architect.md](architect/architect.md)).
Run it when the user asks to see the design, says it is agreed, or wants a drawn design changed (`FLOW/DISCUSS`). Run it too before presenting a proposal, yours or a delegated agent's. Before that, answer in conversation and write nothing.

1. **Design.** Start one Design Architect agent with the design brief: the design's folder, the user's request, and the user's words for each goal, verbatim (`FLOW/DISCUSS`).
   - It never sees the conversation, so quote the user, and do not summarise. A goal's source is the user's own words.
   - An accepted decision from implement is a request too: give its log entry, and say it moves to `decisions`.
   - Answer what the Architect asks from the conversation, in the next brief. Ask the user the rest.
   - Reply to the user. The first line is the reader's result, as the Architect gave it. When it named removed parts and links, the next line names them.
   - Then the texts still failing, the Writer's questions, the Architect's findings and questions, and what is verified, inferred or left out.
   - Link `<design>.v<N>.md` by its absolute path, so it opens in the T3 side viewer, and give the inventory path.
