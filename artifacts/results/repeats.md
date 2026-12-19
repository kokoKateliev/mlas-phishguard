# Repeats: does the score depend on the split?

Full features, operating point `max_val_f1`, test partition. Seed 20261204 is the main run; the others only change the split and the CV folds.

| Seed | LR precision | LR recall | LR F1 | RF precision | RF recall | RF F1 |
|--:|:-:|:-:|:-:|:-:|:-:|:-:|
| 20261204 | 0.630 | 0.554 | 0.590 | 0.773 | 0.591 | 0.670 |
| 1 | 0.795 | 0.453 | 0.577 | 0.759 | 0.728 | 0.743 |
| 2 | 0.781 | 0.408 | 0.536 | 0.826 | 0.688 | 0.750 |
| 3 | 0.771 | 0.452 | 0.570 | 0.794 | 0.666 | 0.724 |
| **mean +- std** | 0.744 +- 0.077 | 0.467 +- 0.062 | 0.568 +- 0.023 | 0.788 +- 0.029 | 0.668 +- 0.057 | 0.722 +- 0.036 |

95% bootstrap interval of the test F1 in the main run (whole domains resampled, 1000 draws): lr-full 0.590 [0.476, 0.682], rf-full 0.670 [0.590, 0.736].
