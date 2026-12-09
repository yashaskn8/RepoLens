# Public development symbol-location benchmark

Eight fixed definition locations were read from the exact existing Humanize
and Weaviate Git revisions before evaluation. Each query supplies only the
symbol name. A hit requires the expected file and definition line to be in a
returned source-index chunk among the first 20 results. MRR@20 treats misses
as zero. The initial public-development regression gate is seven of eight
hits. This small public set is not a held-out fault-localization corpus,
a root-cause precision measurement, or evidence of general retrieval accuracy.
No existing ground-truth case has been changed.

The local metric and inventory tests pass; measured recall requires the
dedicated network-isolated real-repository workflow. The production preview
gate remains closed.
