------------------------------ MODULE QCast ------------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS HonestPeers, ByzPeers, Roots, RMax, MaxH, Fanout

VARIABLES
    rootCnt,
    inflightCnt,
    verified,
    rejected,
    maxFwdH,
    sentChildren,
    peerChunkH,
    disconnected,
    byzDealerSplit

Peers == HonestPeers \cup ByzPeers

Init ==
    /\ rootCnt = 0
    /\ inflightCnt = 0
    /\ verified = {}
    /\ rejected = {}
    /\ maxFwdH = 0
    /\ sentChildren = {}
    /\ peerChunkH = [v \in Peers |-> 0]
    /\ disconnected = {}
    /\ byzDealerSplit = FALSE

ReserveVerify(r) ==
    /\ r \notin verified
    /\ r \notin rejected
    /\ rootCnt + inflightCnt < RMax
    /\ inflightCnt' = inflightCnt + 1
    /\ UNCHANGED <<rootCnt, verified, rejected, maxFwdH, sentChildren, peerChunkH, disconnected, byzDealerSplit>>

FinishVerifyValid(r) ==
    /\ inflightCnt > 0
    /\ r \notin verified
    /\ inflightCnt' = inflightCnt - 1
    /\ rootCnt' = rootCnt + 1
    /\ verified' = verified \cup {r}
    /\ UNCHANGED <<rejected, maxFwdH, sentChildren, peerChunkH, disconnected, byzDealerSplit>>

FinishVerifyInvalid ==
    /\ inflightCnt > 0
    /\ inflightCnt' = inflightCnt - 1
    /\ UNCHANGED <<rootCnt, verified, rejected, maxFwdH, sentChildren, peerChunkH, disconnected, byzDealerSplit>>

ReceiveChunk(v, h) ==
    /\ v \in Peers
    /\ v \notin disconnected
    /\ h \in 1..MaxH
    /\ (v \in HonestPeers => (peerChunkH[v] = 0 \/ h <= peerChunkH[v]))
    /\ IF peerChunkH[v] > 0 /\ h > peerChunkH[v]
       THEN /\ disconnected' = disconnected \cup {v}
            /\ UNCHANGED <<maxFwdH, sentChildren, peerChunkH>>
       ELSE /\ peerChunkH' = [peerChunkH EXCEPT ![v] = h]
            /\ IF h >= 2 /\ h > maxFwdH
               THEN \E targets \in SUBSET (Peers \ (sentChildren \cup {v})) :
                    /\ Cardinality(targets) <= Fanout
                    /\ (h >= 4 => (Cardinality(targets) > 0 \/ Peers \ (sentChildren \cup {v}) = {}))
                    /\ maxFwdH' = h
                    /\ sentChildren' = sentChildren \cup targets
                    /\ UNCHANGED disconnected
               ELSE UNCHANGED <<maxFwdH, sentChildren, disconnected>>
    /\ UNCHANGED <<rootCnt, inflightCnt, verified, rejected, byzDealerSplit>>

DecodeWithReencode(r, mdsConsistent) ==
    /\ r \in verified
    /\ IF ~mdsConsistent
       THEN /\ rejected' = rejected \cup {r}
            /\ byzDealerSplit' = FALSE
       ELSE UNCHANGED <<rejected, byzDealerSplit>>
    /\ UNCHANGED <<rootCnt, inflightCnt, verified, maxFwdH, sentChildren, peerChunkH, disconnected>>

Next ==
    \/ \E r \in Roots : ReserveVerify(r)
    \/ \E r \in Roots : FinishVerifyValid(r)
    \/ FinishVerifyInvalid
    \/ \E v \in Peers, h \in 1..MaxH : ReceiveChunk(v, h)
    \/ \E r \in Roots, ok \in BOOLEAN : DecodeWithReencode(r, ok)

Spec == Init /\ [][Next]_<<rootCnt, inflightCnt, verified, rejected, maxFwdH, sentChildren, peerChunkH, disconnected, byzDealerSplit>>

RootCntNeverExceedsRmax == rootCnt + inflightCnt <= RMax

NoHonestDisconnect == (disconnected \cap HonestPeers) = {}

NoDealerSplit == ~byzDealerSplit

TwoPeerRaceLeavesSlotForH5 ==
    maxFwdH = 3 => Cardinality(sentChildren) <= 2 * Fanout

===========================================================================
