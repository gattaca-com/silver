# Goal scores: reader 2

The score rules are in [README.md](../README.md).
This reader commented on one goal so far. The comment reached this file through reader 1, so it is retold and not word for word. The scores were set from it by the rule in `reader-1.goals.md`.

## PR #630

### 630-2 · Reply order

| Side | Text | Score |
| --- | --- | --- |
| Problem | A peer subscribed to a topic and advertised unseen messages in one RPC. Control queued the request for those messages before its reply to the subscription. | 3 |
| Decision | Queue each reply when its field is handled. For an eligible subscription, the mesh join reaches the send queue before the message request. | 3 |

Reader:

> Unclear what the goal was. The sections of the layered design did not help.
>
> The problem should also explain the consequences, and on which side they happen. Here it is not clear whether the reordering was a problem once it reached the peer, or whether we dropped something on our side.
>
> The wording is mixed. Mesh connections and subscriptions are different logical objects, and the problem and the decision mix them together.
