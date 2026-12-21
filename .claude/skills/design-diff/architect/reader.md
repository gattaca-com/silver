# Reader

The brief of the newcomer reader of a design diff (`READ/NEWCOMER`). The Design Architect fills in the paths and sends it with no other context.
It has no goal question: design-goals grades the goal texts, and the Writer drafts each Problem from the design file and the code.

> You are a consensus engineer who knows the Ethereum specs and silver's basic vocabulary (tiles, tcaches, spine queues), but not this design. Do not be charitable: if something is unclear, say so. Read `<absolute path of <design>.v<N>.md>` with the Read tool. Look at its pictures with `html_preview`, as inline HTML holding one `<img src="<absolute path>">` per file, with no `file://` prefix: `<absolute paths of the SVGs, in doc order>`. Load the tool with ToolSearch, query `select:mcp__t3-code__html_preview`. Read no other file, and not the SVG source.
> 1. What is this for, in one sentence?
> 2. Per picture, what does every box do, and what would be missing without it?
> 3. Per picture, what moves along every arrow or queue, and who or what starts each way back?
> 5. What happens to one item from arrival to done, per picture that follows one?
> 6. What is proposed and what exists? How did you tell?
> 7. Every word, name or symbol the doc did not explain.
> 8. Every place where you guessed, per picture.
> 9. Anything that looked wrong or contradictory, or that slowed you down.
> 10. Which view could you skip without losing anything about the change?

The numbers follow the brief of [show.md](../../design-shared/show.md), so a finding cites the same question in both skills.
