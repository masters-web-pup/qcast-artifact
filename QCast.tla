----------------------------- MODULE QCast -----------------------------
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    HonestPeers,
    ByzPeers,
    HonestRoot,
    ForgedRoots,
    Rmax,
    UntrBudgetMax,
    PeerTokMax,
    PendingCap,
    WaitCap

ASSUME
    /\ HonestPeers # {}
    /\ ByzPeers # {}
    /\ HonestPeers \cap ByzPeers = {}
    /\ HonestRoot \notin ForgedRoots
    /\ Rmax >= 1
    /\ UntrBudgetMax >= 1
    /\ PeerTokMax >= 1
    /\ PendingCap >= 2
    /\ WaitCap >= 1

AllPeers == HonestPeers \cup ByzPeers
AllRoots == {HonestRoot} \cup ForgedRoots

VARIABLES
    rootCnt,
    verifiedRoots,
    inflightMesh,
    inflightUntr,
    inflightRoots,
    inflightMeta,
    pending,
    aggWaitQ,
    untrBudget,
    peerTok,
    disconnected,
    honestSubmittedOnce,
    droppedHonestMesh

vars == <<rootCnt, verifiedRoots, inflightMesh, inflightUntr, inflightRoots,
          inflightMeta, pending, aggWaitQ, untrBudget, peerTok, disconnected,
          honestSubmittedOnce, droppedHonestMesh>>

Max1(x) == IF x > 1 THEN x ELSE 1
UntrCap == Max1(Rmax - 1)

IsMesh(p) == p \in HonestPeers

Init ==
    /\ rootCnt = 0
    /\ verifiedRoots = {}
    /\ inflightMesh = 0
    /\ inflightUntr = 0
    /\ inflightRoots = {}
    /\ inflightMeta = [r \in AllRoots |-> [active |-> FALSE, peer |-> CHOOSE p \in AllPeers : TRUE, valid |-> FALSE]]
    /\ pending = [r \in AllRoots |-> <<>>]
    /\ aggWaitQ = <<>>
    /\ untrBudget = UntrBudgetMax
    /\ peerTok = [p \in AllPeers |-> PeerTokMax]
    /\ disconnected = {}
    /\ honestSubmittedOnce = FALSE
    /\ droppedHonestMesh = FALSE

CountUntrInSeq(s) ==
    Cardinality({i \in 1..Len(s) : ~IsMesh(s[i].peer)})

HasEntry(s, p, val) ==
    \E i \in 1..Len(s) : s[i].peer = p /\ s[i].valid = val

HasWaitEntry(s, r, p, val) ==
    \E i \in 1..Len(s) : s[i].root = r /\ s[i].peer = p /\ s[i].valid = val

SubmitHeader(p, r, val) ==
    /\ p \notin disconnected
    /\ r \notin verifiedRoots
    /\ IF IsMesh(p) THEN (~honestSubmittedOnce /\ r = HonestRoot /\ val = TRUE) ELSE (val = FALSE)
    /\ IF r \in inflightRoots THEN
         /\ IF IsMesh(p) THEN
              /\ IF Len(pending[r]) < PendingCap /\ ~HasEntry(pending[r], p, val) THEN
                   /\ pending' = [pending EXCEPT ![r] = Append(@, [peer |-> p, valid |-> val])]
                   /\ honestSubmittedOnce' = TRUE
                   /\ UNCHANGED <<rootCnt, verifiedRoots, inflightMesh, inflightUntr, inflightRoots,
                                  inflightMeta, aggWaitQ, untrBudget, peerTok, disconnected, droppedHonestMesh>>
                 ELSE
                   /\ droppedHonestMesh' = TRUE
                   /\ honestSubmittedOnce' = TRUE
                   /\ UNCHANGED <<rootCnt, verifiedRoots, inflightMesh, inflightUntr, inflightRoots,
                                  inflightMeta, pending, aggWaitQ, untrBudget, peerTok, disconnected>>
            ELSE
              /\ Len(pending[r]) < PendingCap
              /\ CountUntrInSeq(pending[r]) < PendingCap - 1
              /\ ~HasEntry(pending[r], p, val)
              /\ pending' = [pending EXCEPT ![r] = Append(@, [peer |-> p, valid |-> val])]
              /\ UNCHANGED <<rootCnt, verifiedRoots, inflightMesh, inflightUntr, inflightRoots,
                             inflightMeta, aggWaitQ, untrBudget, peerTok, disconnected,
                             honestSubmittedOnce, droppedHonestMesh>>
       ELSE IF rootCnt >= Rmax THEN
         /\ FALSE
       ELSE IF rootCnt + inflightMesh + inflightUntr >= Rmax THEN
         /\ IF IsMesh(p) THEN
              /\ IF Len(aggWaitQ) < WaitCap /\ ~HasWaitEntry(aggWaitQ, r, p, val) THEN
                   /\ aggWaitQ' = Append(aggWaitQ, [root |-> r, peer |-> p, valid |-> val])
                   /\ honestSubmittedOnce' = TRUE
                   /\ UNCHANGED <<rootCnt, verifiedRoots, inflightMesh, inflightUntr, inflightRoots,
                                  inflightMeta, pending, untrBudget, peerTok, disconnected, droppedHonestMesh>>
                 ELSE
                   /\ droppedHonestMesh' = TRUE
                   /\ honestSubmittedOnce' = TRUE
                   /\ UNCHANGED <<rootCnt, verifiedRoots, inflightMesh, inflightUntr, inflightRoots,
                                  inflightMeta, pending, aggWaitQ, untrBudget, peerTok, disconnected>>
            ELSE
              /\ FALSE
       ELSE
         /\ (~IsMesh(p)) => (inflightUntr < UntrCap /\ untrBudget > 0)
         /\ peerTok[p] > 0
         /\ inflightRoots' = inflightRoots \cup {r}
         /\ inflightMeta' = [inflightMeta EXCEPT ![r] = [active |-> TRUE, peer |-> p, valid |-> val]]
         /\ inflightMesh' = IF IsMesh(p) THEN inflightMesh + 1 ELSE inflightMesh
         /\ inflightUntr' = IF IsMesh(p) THEN inflightUntr ELSE inflightUntr + 1
         /\ untrBudget' = IF IsMesh(p) THEN untrBudget ELSE untrBudget - 1
         /\ peerTok' = [peerTok EXCEPT ![p] = @ - 1]
         /\ honestSubmittedOnce' = IF IsMesh(p) THEN TRUE ELSE honestSubmittedOnce
         /\ UNCHANGED <<rootCnt, verifiedRoots, pending, aggWaitQ, disconnected, droppedHonestMesh>>

VerifyCommit(r) ==
    /\ r \in inflightRoots
    /\ inflightMeta[r].active
    /\ inflightMeta[r].valid
    /\ LET p == inflightMeta[r].peer IN
       /\ rootCnt' = rootCnt + 1
       /\ verifiedRoots' = verifiedRoots \cup {r}
       /\ inflightRoots' = inflightRoots \ {r}
       /\ inflightMeta' = [inflightMeta EXCEPT ![r].active = FALSE]
       /\ inflightMesh' = IF IsMesh(p) THEN inflightMesh - 1 ELSE inflightMesh
       /\ inflightUntr' = IF IsMesh(p) THEN inflightUntr ELSE inflightUntr - 1
       /\ untrBudget' = IF IsMesh(p) THEN untrBudget ELSE untrBudget + 1
       /\ pending' = [pending EXCEPT ![r] = <<>>]
       /\ UNCHANGED <<aggWaitQ, peerTok, disconnected, honestSubmittedOnce, droppedHonestMesh>>

VerifyFail(r) ==
    /\ r \in inflightRoots
    /\ inflightMeta[r].active
    /\ ~inflightMeta[r].valid
    /\ LET p == inflightMeta[r].peer IN
       /\ inflightRoots' = inflightRoots \ {r}
       /\ inflightMeta' = [inflightMeta EXCEPT ![r].active = FALSE]
       /\ inflightMesh' = IF IsMesh(p) THEN inflightMesh - 1 ELSE inflightMesh
       /\ inflightUntr' = IF IsMesh(p) THEN inflightUntr ELSE inflightUntr - 1
       /\ disconnected' = disconnected \cup {p}
       /\ UNCHANGED <<rootCnt, verifiedRoots, pending, aggWaitQ, untrBudget, peerTok,
                      honestSubmittedOnce, droppedHonestMesh>>

PromotePending(r) ==
    /\ r \notin inflightRoots
    /\ r \notin verifiedRoots
    /\ Len(pending[r]) > 0
    /\ LET hd == Head(pending[r])
           p  == hd.peer
           v  == hd.valid
           canAdmit ==
               /\ p \notin disconnected
               /\ rootCnt + inflightMesh + inflightUntr < Rmax
               /\ (~IsMesh(p)) => (inflightUntr < UntrCap /\ untrBudget > 0)
               /\ peerTok[p] > 0
       IN
       /\ pending' = [pending EXCEPT ![r] = Tail(@)]
       /\ IF canAdmit THEN
            /\ inflightRoots' = inflightRoots \cup {r}
            /\ inflightMeta' = [inflightMeta EXCEPT ![r] = [active |-> TRUE, peer |-> p, valid |-> v]]
            /\ inflightMesh' = IF IsMesh(p) THEN inflightMesh + 1 ELSE inflightMesh
            /\ inflightUntr' = IF IsMesh(p) THEN inflightUntr ELSE inflightUntr + 1
            /\ untrBudget' = IF IsMesh(p) THEN untrBudget ELSE untrBudget - 1
            /\ peerTok' = [peerTok EXCEPT ![p] = @ - 1]
            /\ UNCHANGED <<rootCnt, verifiedRoots, aggWaitQ, disconnected, honestSubmittedOnce, droppedHonestMesh>>
          ELSE IF IsMesh(p) /\ rootCnt < Rmax /\ Len(aggWaitQ) < WaitCap THEN
            /\ aggWaitQ' = Append(aggWaitQ, [root |-> r, peer |-> p, valid |-> v])
            /\ UNCHANGED <<rootCnt, verifiedRoots, inflightMesh, inflightUntr, inflightRoots,
                           inflightMeta, untrBudget, peerTok, disconnected, honestSubmittedOnce, droppedHonestMesh>>
          ELSE
            /\ UNCHANGED <<rootCnt, verifiedRoots, inflightMesh, inflightUntr, inflightRoots,
                           inflightMeta, aggWaitQ, untrBudget, peerTok, disconnected, honestSubmittedOnce, droppedHonestMesh>>

PromoteAggWait ==
    /\ Len(aggWaitQ) > 0
    /\ rootCnt + inflightMesh + inflightUntr < Rmax
    /\ LET hd == Head(aggWaitQ)
           r  == hd.root
           p  == hd.peer
           v  == hd.valid
       IN
       /\ aggWaitQ' = Tail(aggWaitQ)
       /\ IF r \notin verifiedRoots /\ r \notin inflightRoots /\ p \notin disconnected /\ peerTok[p] > 0 THEN
            /\ inflightRoots' = inflightRoots \cup {r}
            /\ inflightMeta' = [inflightMeta EXCEPT ![r] = [active |-> TRUE, peer |-> p, valid |-> v]]
            /\ inflightMesh' = inflightMesh + 1
            /\ peerTok' = [peerTok EXCEPT ![p] = @ - 1]
            /\ UNCHANGED <<rootCnt, verifiedRoots, inflightUntr, pending, untrBudget, disconnected,
                           honestSubmittedOnce, droppedHonestMesh>>
          ELSE
            /\ UNCHANGED <<rootCnt, verifiedRoots, inflightMesh, inflightUntr, inflightRoots,
                           inflightMeta, pending, untrBudget, peerTok, disconnected,
                           honestSubmittedOnce, droppedHonestMesh>>

Next ==
    \/ \E p \in HonestPeers : SubmitHeader(p, HonestRoot, TRUE)
    \/ \E p \in ByzPeers, r \in AllRoots : SubmitHeader(p, r, FALSE)
    \/ \E r \in AllRoots : VerifyCommit(r)
    \/ \E r \in AllRoots : VerifyFail(r)
    \/ \E r \in AllRoots : PromotePending(r)
    \/ PromoteAggWait

Fairness ==
    /\ \A r \in AllRoots : WF_vars(VerifyCommit(r))
    /\ \A r \in AllRoots : WF_vars(VerifyFail(r))
    /\ \A r \in AllRoots : WF_vars(PromotePending(r))
    /\ WF_vars(PromoteAggWait)

Spec == Init /\ [][Next]_vars /\ Fairness

TypeOK ==
    /\ rootCnt \in 0..Rmax
    /\ inflightMesh \in 0..Rmax
    /\ inflightUntr \in 0..UntrCap
    /\ untrBudget \in 0..UntrBudgetMax
    /\ \A p \in AllPeers : peerTok[p] \in 0..PeerTokMax
    /\ verifiedRoots \subseteq AllRoots
    /\ inflightRoots \subseteq AllRoots
    /\ disconnected \subseteq AllPeers

RootCntNeverExceedsRmax ==
    rootCnt + inflightMesh + inflightUntr <= Rmax

NoHonestDisconnect ==
    HonestPeers \cap disconnected = {}

InflightMatchesSet ==
    inflightMesh + inflightUntr = Cardinality(inflightRoots)

NoDroppedHonestMesh ==
    ~droppedHonestMesh

HonestEventuallyAdmitted ==
    honestSubmittedOnce ~> (HonestRoot \in verifiedRoots \/ rootCnt = Rmax)

========================================================================
