"""The OWL vocabulary tables split out of cloudg.graph.ontology.

The tables moved to cloudg.graph.ontology_vocabulary; the old private names
must stay importable from cloudg.graph.ontology (the MCP catalog uses them)
and the built schema must declare exactly what the tables list.
"""

from __future__ import annotations

import pytest
from rdflib.namespace import OWL, RDF, RDFS

from cloudg.graph import ontology, ontology_vocabulary
from cloudg.graph.ontology import CM, CMP, CloudOntology
from cloudg.graph.ontology_vocabulary import (
    ASSET_TYPE_CLASSES,
    CLASS_HIERARCHY,
    DATA_PROPERTIES,
    ONTOLOGY_CLASSES,
    class_name,
)
from cloudg.schema.models import AssetType


@pytest.mark.parametrize(
    "old, new",
    [
        ("_ASSET_TYPE_CLASSES", ASSET_TYPE_CLASSES),
        ("_CLASS_HIERARCHY", CLASS_HIERARCHY),
        ("_DATA_PROPERTIES", DATA_PROPERTIES),
        ("_ONTOLOGY_CLASSES", ONTOLOGY_CLASSES),
    ],
)
def test_old_private_names_are_the_same_objects(old, new):
    assert getattr(ontology, old) is new


def test_catalog_style_imports_still_work():
    from cloudg.graph.ontology import _ASSET_TYPE_CLASSES, _DATA_PROPERTIES

    assert _ASSET_TYPE_CLASSES[AssetType.EC2] == "ComputeInstance"
    assert "hasARN" in _DATA_PROPERTIES


def test_public_api_of_ontology_unchanged():
    # The split must not leak the vocabulary into the documented API
    assert "ASSET_TYPE_CLASSES" not in ontology.__all__
    for name in ontology.__all__:
        assert hasattr(ontology, name)
    for name in ontology_vocabulary.__all__:
        assert hasattr(ontology_vocabulary, name)


def test_every_asset_type_has_a_class():
    assert set(ASSET_TYPE_CLASSES) == set(AssetType)
    assert all(isinstance(v, str) and v for v in ASSET_TYPE_CLASSES.values())


def test_explicit_names_win_over_generated_ones():
    assert ASSET_TYPE_CLASSES[AssetType.EC2] == "ComputeInstance"
    assert ASSET_TYPE_CLASSES[AssetType.VNET] == "VirtualNetwork"
    assert ASSET_TYPE_CLASSES[AssetType.K8S_WORKLOAD] == "KubernetesWorkload"


@pytest.mark.parametrize(
    "asset_type, expected",
    [
        (AssetType.EC2, "Ec2"),
        (AssetType.LAMBDA_FUNCTION, "LambdaFunction"),
        (AssetType.ORG_UNIT, "OrgUnit"),
    ],
)
def test_class_name_camel_cases_the_enum_name(asset_type, expected):
    assert class_name(asset_type) == expected


def test_class_name_rejects_non_enum_input():
    with pytest.raises(AttributeError):
        class_name("EC2")  # type: ignore[arg-type]


def test_hierarchy_parents_are_declared_classes():
    assert set(CLASS_HIERARCHY.values()) <= set(ONTOLOGY_CLASSES)
    assert "CloudResource" not in CLASS_HIERARCHY


def test_no_duplicates_in_declared_lists():
    assert len(ONTOLOGY_CLASSES) == len(set(ONTOLOGY_CLASSES))
    assert len(DATA_PROPERTIES) == len(set(DATA_PROPERTIES))


def test_empty_build_declares_the_whole_vocabulary():
    graph = CloudOntology().build([], [])
    for name in ONTOLOGY_CLASSES:
        assert (CM[name], RDF.type, OWL.Class) in graph
    for child, parent in CLASS_HIERARCHY.items():
        assert (CM[child], RDFS.subClassOf, CM[parent]) in graph
    for name in set(ASSET_TYPE_CLASSES.values()) - {"CloudResource"}:
        assert (CM[name], RDF.type, OWL.Class) in graph
    for name in DATA_PROPERTIES:
        assert (CMP[name], RDF.type, OWL.DatatypeProperty) in graph


def test_neighbourhood_walk_handles_missing_and_isolated_assets():
    onto = CloudOntology()
    assert onto.query_asset_neighbourhood("does-not-exist", hops=3) == []
    assert onto.query_asset_neighbourhood("does-not-exist", hops=0) == []
    assert onto.query_asset_neighbourhood("", hops=-5) == []
