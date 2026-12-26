use super::*;

fn program(id: u32) -> AyaTcxProgramOrderEntry {
    AyaTcxProgramOrderEntry {
        id,
        name: None,
        tag: String::new(),
    }
}

#[test]
fn first_and_last_orders_anchor_to_the_observed_edges() {
    let programs = vec![program(11), program(22), program(33)];
    assert_eq!(
        select_tcx_attach_anchor(TcxAttachOrder::First, &programs),
        Some(AyaTcxAttachAnchor {
            relation: TcxAnchorRelation::Before,
            program_id: 11,
        })
    );
    assert_eq!(
        select_tcx_attach_anchor(TcxAttachOrder::Last, &programs),
        Some(AyaTcxAttachAnchor {
            relation: TcxAnchorRelation::After,
            program_id: 33,
        })
    );
}

#[test]
fn an_empty_chain_uses_the_unanchored_edge_order() {
    assert_eq!(select_tcx_attach_anchor(TcxAttachOrder::First, &[]), None);
    assert_eq!(select_tcx_attach_anchor(TcxAttachOrder::Last, &[]), None);
}
