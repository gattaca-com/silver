# Design skill: how to use it

1. **Discuss.** First, discuss the problem with the agent: something is broken, or you want to add new functionality or change the old one.
2. **Design.** At some point, with that whole context, ask it to spawn Mythos to prepare the best design. It considers all the previous discussion, probably with a focus on something you think is important. Then ask Opus to draw the design-diff.
3. **Read.** Read the text and the proposed design in T3. You can also check it in any editor, as it is just an MD file with SVG pictures.

   Example view from a real design. Grey is what exists today, orange is what the design proposes:

   ![Beacon state view of the B′ Gloas sync design](../design-current/example/bprime.v4.L1-BS.svg)

   The full doc, with goals and all views: [bprime.v4.md](../design-current/example/bprime.v4.md).
4. **Adjust.** Check some components and ask to change the design if you don't like it.
5. **Implement.** When the design feels OK, ask to spawn the Implementer part of the skill. (Still in development: the part where it says how it isolates components for implementation, and their potential cost in lines of code.)
6. **Test.** Ask it to test, for example in Kurtosis.
7. **Check the code.** Ideally, check the code at this point and say what you don't like in it. Eventually the implementer should be good enough that you don't spend much time on the code. You still understand what was implemented, and that no component drifted from the proposed design.
8. **PR.** The MD file can go into the PR description, so reviewers understand the change more easily.
