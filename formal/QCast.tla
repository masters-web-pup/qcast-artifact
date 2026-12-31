------------------------------ MODULE QCast ------------------------------
EXTENDS Naturals, FiniteSets, Sequences

CONSTANTS HonestNodes, ByzNodes, Roots, RMax, MaxH, Fanout

VARIABLES
    rootCnt,
    inflightCnt,
    verified,
    rejected,
    maxFwdH,
    sentChildren,
    peerChunkH,
    disconnected,
    honestDeliveredH5,
    byzDealerSplit

Nodes == HonestNodes \cup ByzNodes

Init ==
    /\ rootCnt = [u \in HonestNodes |-> 0]
    /\ inflightCnt = [u \in HonestNodes |-> 0]
    /\ verified = [u \in HonestNodes |-> {}]
    /\ rejected = [u \in HonestNodes |-> {}]
    /\ maxFwdH = [u \in HonestNodes |-> 0]
    /\ sentChildren = [u \in HonestNodes |-> {}]
    /\ peerChunkH = [u \in HonestNodes |-> [v \in Nodes |-> 0]]
    /\ disconnected = [u \in HonestNodes |-> {}]
    /\ honestDeliveredH5 = [u \in HonestNodes |-> FALSE]
    /\ byzDealerSplit = FALSE

ReserveVerify(u, r) ==
    /\ r \notin verified[u]
    /\ r \notin rejected[u]
    /\ rootCnt[u] + inflightCnt[u] < RMax
    /\ inflightCnt' = [inflightCnt EXCEPT ![u] = @ + 1]
    /\ UNCHANGED <<rootCnt, verified, rejected, maxFwdH, sentChildren, peerChunkH, disconnected, honestDeliveredH5, byzDealerSplit>>

FinishVerifyValid(u, r) ==
    /\ inflightCnt[u] > 0
    /\ r \notin verified[u]
    /\ inflightCnt' = [inflightCnt EXCEPT ![u] = @ - 1]
    /\ rootCnt' = [rootCnt EXCEPT ![u] = @ + 1]
    /\ verified' = [verified EXCEPT ![u] = @ \cup {r}]
    /\ UNCHANGED <<rejected, maxFwdH, sentChildren, peerChunkH, disconnected, honestDeliveredH5, byzDealerSplit>>

FinishVerifyInvalid(u) ==
    /\ inflightCnt[u] > 0
    /\ inflightCnt' = [inflightCnt EXCEPT ![u] = @ - 1]
    /\ UNCHANGED <<rootCnt, verified, rejected, maxFwdH, sentChildren, peerChunkH, disconnected, honestDeliveredH5, byzDealerSplit>>

ReceiveChunk(u, v, h) ==
    /\ v \in Nodes \ {u}
    /\ v \notin disconnected[u]
    /\ h \in 1..MaxH
    /\ IF peerChunkH[u][v] > 0 /\ h > peerChunkH[u][v]
       THEN /\ disconnected' = [disconnected EXCEPT ![u] = @ \cup {v}]
            /\ UNCHANGED <<maxFwdH, sentChildren, peerChunkH, honestDeliveredH5>>
       ELSE /\ peerChunkH' = [peerChunkH EXCEPT ![u][v] = h]
            /\ IF h >= 2 /\ h > maxFwdH[u]
               THEN \E targets \in SUBSET (Nodes \ (sentChildren[u] \cup {u, v})) :
                    /\ Cardinality(targets) <= Fanout
                    /\ (h >= 4 => (Cardinality(targets) > 0 \/ Nodes \ (sentChildren[u] \cup {u, v}) = {}))
                    /\ maxFwdH' = [maxFwdH EXCEPT ![u] = h]
                    /\ sentChildren' = [sentChildren EXCEPT ![u] = @ \cup targets]
                    /\ honestDeliveredH5' = [honestDeliveredH5 EXCEPT ![u] = @ \/ (h >= 5 /\ Cardinality(targets) > 0)]
                    /\ UNCHANGED disconnected
               ELSE UNCHANGED <<maxFwdH, sentChildren, disconnected, honestDeliveredH5>>
    /\ UNCHANGED <<rootCnt, inflightCnt, verified, rejected, byzDealerSplit>>

DecodeWithReencode(u, r, mdsConsistent) ==
    /\ r \in verified[u]
    /\ IF ~mdsConsistent
       THEN /\ rejected' = [rejected EXCEPT ![u] = @ \cup {r}]
            /\ byzDealerSplit' = FALSE
       ELSE /\ UNCHANGED <<rejected, byzDealerSplit>>
    /\ UNCHANGED <<rootCnt, inflightCnt, verified, maxFwdH, sentChildren, peerChunkH, disconnected, honestDeliveredH5>>

Next ==
    \/ \E u \in HonestNodes, r \in Roots : ReserveVerify(u, r)
    \/ \E u \in HonestNodes, r \in Roots : FinishVerifyValid(u, r)
    \/ \E u \in HonestNodes : FinishVerifyInvalid(u)
    \/ \E u \in HonestNodes, v \in Nodes, h \in 1..MaxH : ReceiveChunk(u, v, h)
    \/ \E u \in HonestNodes, r \in Roots, ok \in BOOLEAN : DecodeWithReencode(u, r, ok)

Spec == Init /\ [][Next]_<<rootCnt, inflightCnt, verified, rejected, maxFwdH, sentChildren, peerChunkH, disconnected, honestDeliveredH5, byzDealerSplit>>

RootCntNeverExceedsRmax ==
    \A u \in HonestNodes : rootCnt[u] + inflightCnt[u] <= RMax

NoHonestDisconnectFromAscending ==
    \A u \in HonestNodes : (disconnected[u] \cap HonestNodes) = {}

NoDealerSplit == ~byzDealerSplit

TwoPeerRaceLeavesSlotForH5 ==
    \A u \in HonestNodes :
        maxFwdH[u] = 3 => Cardinality(sentChildren[u]) <= 2 * Fanout

===========================================================================
