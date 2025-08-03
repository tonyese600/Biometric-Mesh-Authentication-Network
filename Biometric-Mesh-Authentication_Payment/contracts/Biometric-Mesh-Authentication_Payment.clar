;; Biometric Mesh Authentication Network
;; A decentralized authentication system using biometric data hashes

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-unauthorized (err u102))
(define-constant err-invalid-biometric (err u103))
(define-constant err-already-exists (err u104))
(define-constant err-node-not-trusted (err u105))
(define-constant err-insufficient-confirmations (err u106))
(define-constant err-session-expired (err u107))

;; Data Variables
(define-data-var network-active bool true)
(define-data-var min-confirmations uint u3)
(define-data-var max-nodes uint u100)
(define-data-var timestamp-counter uint u1000)
(define-data-var session-counter uint u0)

;; Data Maps
;; Store biometric hash templates (never store raw biometric data)
(define-map biometric-identities 
    { user-id: principal }
    { 
        biometric-hash: (buff 32),
        template-hash: (buff 32),
        created-at: uint,
        updated-at: uint,
        active: bool,
        trust-score: uint
    }
)

;; Mesh network nodes for distributed authentication
(define-map mesh-nodes
    { node-id: principal }
    {
        node-address: principal,
        public-key: (buff 33),
        trust-level: uint,
        uptime-score: uint,
        created-at: uint,
        active: bool,
        region: (string-ascii 10)
    }
)

;; Authentication sessions
(define-map auth-sessions
    { session-id: uint }
    {
        user-id: principal,
        requesting-node: principal,
        challenge-hash: (buff 32),
        created-at: uint,
        expires-at: uint,
        status: (string-ascii 20),
        confirmations: uint
    }
)

;; Node confirmations for authentication
(define-map session-confirmations
    { session-id: uint, node-id: principal }
    {
        confirmed: bool,
        confidence-score: uint,
        timestamp: uint,
        signature: (buff 65)
    }
)

;; Biometric matching results cache
(define-map biometric-matches
    { user-id: principal, challenge-hash: (buff 32) }
    {
        match-score: uint,
        verified-by: principal,
        timestamp: uint,
        valid-until: uint
    }
)

;; Trust relationships between nodes
(define-map node-trust-matrix
    { node-a: principal, node-b: principal }
    {
        trust-score: uint,
        interactions: uint,
        last-updated: uint
    }
)

;; Helper functions
(define-private (get-current-time)
    (let ((current-counter (var-get timestamp-counter)))
        (var-set timestamp-counter (+ current-counter u1))
        current-counter
    )
)

(define-private (generate-session-id)
    (let ((current-session (var-get session-counter)))
        (var-set session-counter (+ current-session u1))
        current-session
    )
)

;; Read-only functions

;; Check if user is registered
(define-read-only (is-user-registered (user principal))
    (is-some (map-get? biometric-identities { user-id: user }))
)

;; Get user biometric info (without sensitive data)
(define-read-only (get-user-info (user principal))
    (match (map-get? biometric-identities { user-id: user })
        user-data (ok {
            created-at: (get created-at user-data),
            updated-at: (get updated-at user-data),
            active: (get active user-data),
            trust-score: (get trust-score user-data)
        })
        (err err-not-found)
    )
)

;; Check if node is trusted
(define-read-only (is-node-trusted (node principal))
    (match (map-get? mesh-nodes { node-id: node })
        node-data (and 
            (get active node-data)
            (> (get trust-level node-data) u50)
        )
        false
    )
)

;; Get session status
(define-read-only (get-session-status (session-id uint))
    (map-get? auth-sessions { session-id: session-id })
)

;; Calculate network consensus for authentication
(define-read-only (calculate-consensus (session-id uint))
    (match (map-get? auth-sessions { session-id: session-id })
        session-data (let 
            (
                (confirmations (get confirmations session-data))
                (min-required (var-get min-confirmations))
            )
            (>= confirmations min-required)
        )
        false
    )
)

;; Check if session is expired (using current counter value without incrementing)
(define-read-only (is-session-expired (session-id uint))
    (match (map-get? auth-sessions { session-id: session-id })
        session-data (> (var-get timestamp-counter) (get expires-at session-data))
        true
    )
)

;; Get network statistics
(define-read-only (get-network-stats)
    (ok {
        active: (var-get network-active),
        min-confirmations: (var-get min-confirmations),
        max-nodes: (var-get max-nodes),
        current-time: (var-get timestamp-counter)
    })
)

;; Public functions

;; Register a new biometric identity
(define-public (register-biometric-identity 
    (biometric-hash (buff 32))
    (template-hash (buff 32))
)
    (let 
        (
            (user tx-sender)
            (current-time (get-current-time))
        )
        (asserts! (var-get network-active) (err err-unauthorized))
        (asserts! (is-none (map-get? biometric-identities { user-id: user })) 
                  (err err-already-exists))
        (asserts! (> (len biometric-hash) u0) (err err-invalid-biometric))
        
        (map-set biometric-identities
            { user-id: user }
            {
                biometric-hash: biometric-hash,
                template-hash: template-hash,
                created-at: current-time,
                updated-at: current-time,
                active: true,
                trust-score: u100
            }
        )
        (ok user)
    )
)

;; Register a mesh network node
(define-public (register-mesh-node 
    (public-key (buff 33))
    (region (string-ascii 10))
)
    (let 
        (
            (node tx-sender)
            (current-time (get-current-time))
        )
        (asserts! (var-get network-active) (err err-unauthorized))
        (asserts! (is-none (map-get? mesh-nodes { node-id: node })) 
                  (err err-already-exists))
        
        (map-set mesh-nodes
            { node-id: node }
            {
                node-address: node,
                public-key: public-key,
                trust-level: u75,
                uptime-score: u100,
                created-at: current-time,
                active: true,
                region: region
            }
        )
        (ok node)
    )
)

;; Initiate authentication session
(define-public (initiate-auth-session 
    (challenge-hash (buff 32))
    (expires-in uint)
)
    (let 
        (
            (user tx-sender)
            (current-time (get-current-time))
            (expires-at (+ current-time expires-in))
            (session-id (generate-session-id))
        )
        (asserts! (var-get network-active) (err err-unauthorized))
        (asserts! (is-user-registered user) (err err-not-found))
        
        (map-set auth-sessions
            { session-id: session-id }
            {
                user-id: user,
                requesting-node: contract-caller,
                challenge-hash: challenge-hash,
                created-at: current-time,
                expires-at: expires-at,
                status: "pending",
                confirmations: u0
            }
        )
        (ok session-id)
    )
)

;; Submit biometric verification from mesh node
(define-public (submit-biometric-verification
    (session-id uint)
    (user-id principal)
    (match-confidence uint)
    (signature (buff 65))
)
    (let 
        (
            (verifying-node tx-sender)
            (current-time (get-current-time))
        )
        (asserts! (var-get network-active) (err err-unauthorized))
        (asserts! (is-node-trusted verifying-node) (err err-node-not-trusted))
        (asserts! (<= match-confidence u100) (err err-unauthorized))
        
        (match (map-get? auth-sessions { session-id: session-id })
            session-data (let ((new-confirmations (+ (get confirmations session-data) u1)))
                (asserts! (is-eq (get user-id session-data) user-id) (err err-unauthorized))
                (asserts! (< current-time (get expires-at session-data)) (err err-session-expired))
                
                ;; Record the confirmation
                (map-set session-confirmations
                    { session-id: session-id, node-id: verifying-node }
                    {
                        confirmed: (> match-confidence u70),
                        confidence-score: match-confidence,
                        timestamp: current-time,
                        signature: signature
                    }
                )
                
                ;; Update session confirmation count
                (map-set auth-sessions
                    { session-id: session-id }
                    (merge session-data { 
                        confirmations: new-confirmations,
                        status: (if (>= new-confirmations (var-get min-confirmations))
                                    "confirmed"
                                    "pending")
                    })
                )
                (ok new-confirmations)
            )
            (err err-not-found)
        )
    )
)

;; Finalize authentication based on network consensus
(define-public (finalize-authentication (session-id uint))
    (let ((current-time (get-current-time)))
        (match (map-get? auth-sessions { session-id: session-id })
            session-data (let 
                (
                    (user-id (get user-id session-data))
                    (has-consensus (calculate-consensus session-id))
                )
                (asserts! (is-eq tx-sender user-id) (err err-unauthorized))
                (asserts! has-consensus (err err-insufficient-confirmations))
                (asserts! (< current-time (get expires-at session-data)) (err err-session-expired))
                
                (map-set auth-sessions
                    { session-id: session-id }
                    (merge session-data { status: "authenticated" })
                )
                (ok true)
            )
            (err err-not-found)
        )
    )
)

;; Update biometric template (re-enrollment)
(define-public (update-biometric-template 
    (new-biometric-hash (buff 32))
    (new-template-hash (buff 32))
)
    (let 
        (
            (user tx-sender)
            (current-time (get-current-time))
        )
        (match (map-get? biometric-identities { user-id: user })
            user-data (begin
                (asserts! (get active user-data) (err err-unauthorized))
                (map-set biometric-identities
                    { user-id: user }
                    (merge user-data { 
                        biometric-hash: new-biometric-hash,
                        template-hash: new-template-hash,
                        updated-at: current-time
                    })
                )
                (ok true)
            )
            (err err-not-found)
        )
    )
)

;; Update node trust score based on performance
(define-public (update-node-trust 
    (node-id principal)
    (new-trust-level uint)
)
    (begin
        (asserts! (is-eq tx-sender contract-owner) (err err-owner-only))
        (asserts! (<= new-trust-level u100) (err err-unauthorized))
        
        (match (map-get? mesh-nodes { node-id: node-id })
            node-data (begin
                (map-set mesh-nodes
                    { node-id: node-id }
                    (merge node-data { trust-level: new-trust-level })
                )
                (ok true)
            )
            (err err-not-found)
        )
    )
)

;; Record trust relationship between nodes
(define-public (record-node-interaction
    (node-a principal)
    (node-b principal)
    (interaction-score uint)
)
    (let 
        (
            (current-time (get-current-time))
            (existing-trust (default-to 
                { trust-score: u50, interactions: u0, last-updated: u0 }
                (map-get? node-trust-matrix { node-a: node-a, node-b: node-b })
            ))
            (new-interactions (+ (get interactions existing-trust) u1))
            (weighted-score (/ (+ (* (get trust-score existing-trust) (get interactions existing-trust)) 
                                  interaction-score) 
                              new-interactions))
        )
        (asserts! (or (is-eq tx-sender node-a) (is-eq tx-sender node-b)) (err err-unauthorized))
        (asserts! (<= interaction-score u100) (err err-unauthorized))
        
        (map-set node-trust-matrix
            { node-a: node-a, node-b: node-b }
            {
                trust-score: weighted-score,
                interactions: new-interactions,
                last-updated: current-time
            }
        )
        (ok weighted-score)
    )
)

;; Get node trust relationship
(define-read-only (get-node-trust (node-a principal) (node-b principal))
    (map-get? node-trust-matrix { node-a: node-a, node-b: node-b })
)

;; Administrative functions

;; Deactivate user account
(define-public (deactivate-user (user-id principal))
    (begin
        (asserts! (is-eq tx-sender contract-owner) (err err-owner-only))
        
        (match (map-get? biometric-identities { user-id: user-id })
            user-data (begin
                (map-set biometric-identities
                    { user-id: user-id }
                    (merge user-data { active: false })
                )
                (ok true)
            )
            (err err-not-found)
        )
    )
)

;; Deactivate mesh node
(define-public (deactivate-node (node-id principal))
    (begin
        (asserts! (is-eq tx-sender contract-owner) (err err-owner-only))
        
        (match (map-get? mesh-nodes { node-id: node-id })
            node-data (begin
                (map-set mesh-nodes
                    { node-id: node-id }
                    (merge node-data { active: false })
                )
                (ok true)
            )
            (err err-not-found)
        )
    )
)

;; Update minimum confirmations required
(define-public (update-min-confirmations (new-min uint))
    (begin
        (asserts! (is-eq tx-sender contract-owner) (err err-owner-only))
        (asserts! (and (>= new-min u1) (<= new-min u10)) (err err-unauthorized))
        (var-set min-confirmations new-min)
        (ok new-min)
    )
)

;; Emergency network shutdown
(define-public (emergency-shutdown)
    (begin
        (asserts! (is-eq tx-sender contract-owner) (err err-owner-only))
        (var-set network-active false)
        (ok true)
    )
)

;; Reactivate network
(define-public (reactivate-network)
    (begin
        (asserts! (is-eq tx-sender contract-owner) (err err-owner-only))
        (var-set network-active true)
        (ok true)
    )
)