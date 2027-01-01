------------------------------ MODULE QCast ------------------------------
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS
    HonestPeers,
    ByzPeers,
    Roots,
    HonestRoot,
    Rmax,
    UntrBudgetMax,
    PeerTokMax,
    PendingCap

ASSUME
    /\ HonestPeers \cap ByzPeers = {}
    /\ HonestRoot \in Roots
    /\ Rmax \in Nat \ {0}
    /\ UntrBudgetMax \in Nat \ {0}
    /\ PeerTokMax \in Nat \ {0}
    /\ PendingCap \in Nat \ {0}

Peers == HonestPeers \cup ByzPeers

VARIABLES
    rootCnt,
    inflightAgg,
    inflightRoots,
    verifiedRoots,
    rejectedRoots,
    peerTok,
    untrBudget,
    disconnected,
    pending,
    peerChunkH,
    inflightOwner,
    honestSubmitted

vars == <<
    rootCnt, inflightAgg, inflightRoots, verifiedRoots, rejectedRoots,
    peerTok, untrBudget, disconnected, pending, peerChunkH,
    inflightOwner, honestSubmitted
>>

TypeOK ==
    /\ rootCnt \in 0..Rmax
    /\ inflightAgg \in 0..Rmax
    /\ inflightRoots \subseteq Roots
    /\ verifiedRoots \subseteq Roots
    /\ rejectedRoots \subseteq Roots
    /\ peerTok \in [Peers -> 0..PeerTokMax]
    /\ untrBudget \in 0..UntrBudgetMax
    /\ disconnected \subseteq Peers
    /\ Len(pending) <= PendingCap
    /\ peerChunkH \in [Peers -> {0, 2, 5}]
    /\ inflightOwner \in [Roots -> Peers \cup {"NONE"}]
    /\ honestSubmitted \in BOOLEAN

Init ==
    /\ rootCnt = 0
    /\ inflightAgg = 0
    /\ inflightRoots = {}
    /\ verifiedRoots = {}
    /\ rejectedRoots = {}
    /\ peerTok = [p \in Peers |-> PeerTokMax]
    /\ untrBudget = UntrBudgetMax
    /\ disconnected = {}
    /\ pending = <<>>
    /\ peerChunkH = [p \in Peers |-> 0]
    /\ inflightOwner = [r \in Roots |-> "NONE"]
    /\ honestSubmitted = FALSE

SubmitAtomic(p, r) ==
    /\ p \notin disconnected
    /\ r \notin verifiedRoots
    /\ r \notin rejectedRoots
    /\ r \notin inflightRoots
    /\ rootCnt + inflightAgg < Rmax
    /\ (p \in ByzPeers => untrBudget > 0)
    /\ peerTok[p] > 0
    /\ (p \in HonestPeers => r = HonestRoot)
    /\ inflightAgg' = inflightAgg + 1
    /\ inflightRoots' = inflightRoots \cup {r}
    /\ inflightOwner' = [inflightOwner EXCEPT ![r] = p]
    /\ peerTok' = [peerTok EXCEPT ![p] = @ - 1]
    /\ untrBudget' = IF p \in ByzPeers THEN untrBudget - 1 ELSE untrBudget
    /\ honestSubmitted' = IF p \in HonestPeers THEN TRUE ELSE honestSubmitted
    /\ UNCHANGED <<rootCnt, verifiedRoots, rejectedRoots, disconnected, pending, peerChunkH>>

EnqueueInflight(p, r) ==
    /\ p \notin disconnected
    /\ r \in inflightRoots
    /\ Len(pending) < PendingCap
    /\ (p \in HonestPeers => r = HonestRoot)
    /\ pending' = Append(pending, <<p, r>>)
    /\ honestSubmitted' = IF p \in HonestPeers THEN TRUE ELSE honestSubmitted
    /\ UNCHANGED <<
        rootCnt, inflightAgg, inflightRoots, verifiedRoots, rejectedRoots,
        peerTok, untrBudget, disconnected, peerChunkH, inflightOwner
    >>

VerifySuccess(r) ==
    /\ r \in inflightRoots
    /\ LET p == inflightOwner[r] IN
       /\ p \in HonestPeers
       /\ inflightAgg' = inflightAgg - 1
       /\ rootCnt' = rootCnt + 1
       /\ verifiedRoots' = verifiedRoots \cup {r}
       /\ inflightRoots' = inflightRoots \setminus {r}
       /\ inflightOwner' = [inflightOwner EXCEPT ![r] = "NONE"]
       /\ UNCHANGED <<
            rejectedRoots, peerTok, untrBudget, disconnected,
            pending, peerChunkH, honestSubmitted
          >>

VerifyFail(r) ==
    /\ r \in inflightRoots
    /\ LET p == inflightOwner[r] IN
       /\ p \in ByzPeers
       /\ inflightAgg' = inflightAgg - 1
       /\ inflightRoots' = inflightRoots \setminus {r}
       /\ inflightOwner' = [inflightOwner EXCEPT ![r] = "NONE"]
       /\ disconnected' = disconnected \cup {p}
       /\ UNCHANGED <<
            rootCnt, verifiedRoots, rejectedRoots, peerTok,
            untrBudget, pending, peerChunkH, honestSubmitted
          >>

PromotePending ==
    /\ Len(pending) > 0
    /\ LET head == Head(pending)
           p == head[1]
           r == head[2]
       IN
       /\ pending' = Tail(pending)
       /\ IF /\ p \notin disconnected
             /\ r \notin verifiedRoots
             /\ r \notin rejectedRoots
             /\ r \notin inflightRoots
             /\ rootCnt + inflightAgg < Rmax
             /\ (p \in ByzPeers => untrBudget > 0)
             /\ peerTok[p] > 0
          THEN
             /\ inflightAgg' = inflightAgg + 1
             /\ inflightRoots' = inflightRoots \cup {r}
             /\ inflightOwner' = [inflightOwner EXCEPT ![r] = p]
             /\ peerTok' = [peerTok EXCEPT ![p] = @ - 1]
             /\ untrBudget' = IF p \in ByzPeers THEN untrBudget - 1 ELSE untrBudget
             /\ UNCHANGED <<rootCnt, verifiedRoots, rejectedRoots, disconnected, peerChunkH, honestSubmitted>>
          ELSE
             UNCHANGED <<
                rootCnt, inflightAgg, inflightRoots, verifiedRoots, rejectedRoots,
                peerTok, untrBudget, disconnected, peerChunkH, inflightOwner, honestSubmitted
             >>

RecvPullChunk(p) ==
    /\ p \notin disconnected
    /\ UNCHANGED vars

RecvPushChunk(p, h) ==
    /\ p \notin disconnected
    /\ h \in {2, 5}
    /\ (p \in HonestPeers => (peerChunkH[p] = 0 \/ h <= peerChunkH[p]))
    /\ IF peerChunkH[p] > 0 /\ h > peerChunkH[p]
       THEN
          /\ disconnected' = disconnected \cup {p}
          /\ UNCHANGED <<
                rootCnt, inflightAgg, inflightRoots, verifiedRoots, rejectedRoots,
                peerTok, untrBudget, pending, peerChunkH, inflightOwner, honestSubmitted
             >>
       ELSE
          /\ peerChunkH' = [peerChunkH EXCEPT ![p] = h]
          /\ UNCHANGED <<
                rootCnt, inflightAgg, inflightRoots, verifiedRoots, rejectedRoots,
                peerTok, untrBudget, disconnected, pending, inflightOwner, honestSubmitted
             >>

Next ==
    \/ \E p \in Peers, r \in Roots : SubmitAtomic(p, r)
    \/ \E p \in Peers, r \in Roots : EnqueueInflight(p, r)
    \/ \E r \in Roots : VerifySuccess(r)
    \/ \E r \in Roots : VerifyFail(r)
    \/ PromotePending
    \/ \E p \in Peers : RecvPullChunk(p)
    \/ \E p \in Peers, h \in {2, 5} : RecvPushChunk(p, h)

Fairness ==
    /\ \A r \in Roots : WF_vars(VerifySuccess(r))
    /\ \A r \in Roots : WF_vars(VerifyFail(r))
    /\ WF_vars(PromotePending)

Spec == Init /\ [][Next]_vars /\ Fairness

RootCntNeverExceedsRmax ==
    rootCnt + inflightAgg <= Rmax

NoHonestDisconnect ==
    disconnected \cap HonestPeers = {}

InflightMatchesSet ==
    inflightAgg = Cardinality(inflightRoots)

HonestEventuallyAdmitted ==
    honestSubmitted ~> (HonestRoot \in verifiedRoots \/ rootCnt = Rmax)

==========================================================================
